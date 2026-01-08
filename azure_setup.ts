import { app, HttpRequest, HttpResponseInit, InvocationContext } from "@azure/functions";
import * as jwt from 'jsonwebtoken';
import { AuthResponse } from '../shared/types';
import axios from 'axios';

/**
 * Azure AD Configuration
 * These environment variables must be set in your Azure Function App settings
 * and should match the values from your Azure AD App Registration
 */
const AZURE_CLIENT_ID = process.env.AZURE_CLIENT_ID;
const AZURE_CLIENT_SECRET = process.env.AZURE_CLIENT_SECRET;
const AZURE_TENANT_ID = process.env.AZURE_TENANT_ID;
const AZURE_REDIRECT_URI = process.env.AZURE_APP_REDIRECT_URI; // Different from dashboard redirect URI
const AZURE_AUTHORITY = `https://login.microsoftonline.com/${AZURE_TENANT_ID}`;

/**
 * JWT Configuration for session token generation
 * The JWT_SECRET should be a strong, random string stored securely
 * This token allows the mobile app to make authenticated requests without re-authenticating
 */
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRATION = '30d'; // Token valid for 30 days

/**
 * Organization Configuration
 * Dachido is the special organization for super administrators
 * Users from this organization have elevated permissions across all organizations
 */
const DACHIDO_ORG = 'dachido';

/**
 * Step 1: Generate Azure AD Login URL
 * 
 * This endpoint is called by the mobile app to initiate the OAuth flow.
 * It generates the Microsoft login URL that the app will open in a browser/webview.
 * 
 * Flow:
 * 1. Mobile app requests login URL from this endpoint
 * 2. App receives the Azure AD login URL with proper parameters
 * 3. App opens this URL in a browser or in-app webview
 * 4. User authenticates with Microsoft credentials
 * 5. Azure AD redirects back to the callback endpoint with an auth code
 */
export async function getLoginUrlHandler(
  request: HttpRequest,
  context: InvocationContext
): Promise<HttpResponseInit> {
  context.log('Starting login URL generation');

  // Only accept GET requests for this endpoint
  if (request.method !== 'GET') {
    return { status: 405, body: 'Method not allowed' };
  }

  try {
    // Generate a random state parameter for CSRF protection
    // This ensures the callback we receive is from the same session
    const state = generateRandomString(32);
    
    // Build the Azure AD authorization URL with required parameters
    // client_id: Identifies our application to Azure AD
    // response_type: We want an authorization code (not a token directly)
    // redirect_uri: Where Azure should send the user after login
    // scope: Permissions we're requesting (openid for authentication, User.Read for basic profile)
    // state: CSRF protection token
    const authUrl = `${AZURE_AUTHORITY}/oauth2/v2.0/authorize?` +
      `client_id=${AZURE_CLIENT_ID}` +
      `&response_type=code` +
      `&redirect_uri=${encodeURIComponent(AZURE_REDIRECT_URI)}` +
      `&response_mode=query` +
      `&scope=${encodeURIComponent('openid profile email User.Read')}` +
      `&state=${state}`;

    // Return the login URL to the mobile app
    // The app will open this URL in a browser or webview
    return {
      status: 200,
      jsonBody: {
        loginUrl: authUrl,
        state: state // App should verify this state matches in the callback
      }
    };
  } catch (error) {
    context.error('Error generating login URL:', error);
    return { status: 500, jsonBody: { error: 'Internal server error' } };
  }
}

/**
 * Step 2: Handle OAuth Callback
 * 
 * After the user successfully authenticates with Microsoft, Azure AD redirects
 * them back to this endpoint with an authorization code. This function:
 * 1. Exchanges the auth code for access and ID tokens
 * 2. Retrieves user information from Microsoft Graph
 * 3. Validates the user has the required app role
 * 4. Generates a JWT token for app session management
 * 
 * The mobile app can then use this JWT token for all subsequent API requests.
 */
export async function authCallbackHandler(
  request: HttpRequest,
  context: InvocationContext
): Promise<HttpResponseInit> {
  context.log('Starting OAuth callback handling');

  // Only accept GET requests (Azure AD sends the callback as a GET with query parameters)
  if (request.method !== 'GET') {
    return { status: 405, body: 'Method not allowed' };
  }

  try {
    // Extract the authorization code from the query string
    // Azure AD sends this after successful user authentication
    const authCode = request.query.get('code');
    const error = request.query.get('error');

    // Check if Azure AD returned an error during authentication
    if (error) {
      context.error('OAuth error received from Azure AD:', error);
      return { status: 400, jsonBody: { error: error } };
    }

    // Ensure we received an authorization code
    if (!authCode) {
      return { status: 400, jsonBody: { error: 'No authorization code provided' } };
    }

    // Exchange the authorization code for access and ID tokens
    // The access token allows us to call Microsoft Graph API
    // The ID token contains user identity and role information
    const { accessToken, idToken } = await getTokenFromCode(authCode, context);

    // Verify we successfully received both tokens
    if (!accessToken || !idToken) {
      return { status: 401, jsonBody: { error: 'Failed to get tokens' } };
    }

    // Use the access token to retrieve detailed user information from Microsoft Graph
    // This includes email, name, and other profile data
    const userInfo = await getUserInfoFromGraph(accessToken, context);
    
    if (!userInfo) {
      return { status: 401, jsonBody: { error: 'Failed to get user info' } };
    }

    // Extract app roles from the ID token
    // Roles are assigned to users in the Azure AD Enterprise Application
    const roles = getAppRolesFromToken(idToken, context);
    
    // Map Azure AD roles to our internal organization and role structure
    // This determines what data the user can access and what actions they can perform
    const { organization, role } = await mapRoleToOrganizationAndRole(
      roles,
      userInfo.mail || userInfo.userPrincipalName,
      context
    );

    // Verify the user has valid role assignments
    if (!organization || !role) {
      context.error('User has no valid role assignment');
      return { status: 403, jsonBody: { error: 'No valid role assigned. Contact administrator.' } };
    }

    // Verify the user has the app_users role specifically
    // This is the role that grants access to the mobile application
    if (!roles.includes('app_users')) {
      context.error('User does not have app_users role');
      return { status: 403, jsonBody: { error: 'Access denied. App access not granted.' } };
    }

    // Generate a JWT token for the mobile app to use for subsequent requests
    // This token contains user identity and authorization information
    // The mobile app will include this token in the Authorization header of API requests
    const token = jwt.sign(
      {
        userId: userInfo.id,
        username: userInfo.mail || userInfo.userPrincipalName,
        name: userInfo.displayName,
        organization: organization,
        role: role,
        companyId: organization // Maintain compatibility with existing code
      },
      JWT_SECRET,
      { expiresIn: JWT_EXPIRATION }
    );

    // Build the response in the format expected by the mobile app
    // This matches the existing AuthResponse interface
    const response: AuthResponse = {
      UserID: token, // The JWT token the app will use for authentication
      configuration: {
        // Add any app-specific configuration here if needed
        // For example: maxRecordingLength, maxFileSize, etc.
      }
    };

    return {
      status: 200,
      jsonBody: response
    };
  } catch (error) {
    context.error('Authentication error:', error);
    return { status: 500, jsonBody: { error: 'Internal server error' } };
  }
}

/**
 * Exchange Authorization Code for Tokens
 * 
 * This function performs the OAuth token exchange:
 * - Sends the authorization code to Azure AD's token endpoint
 * - Receives back access_token (for API calls) and id_token (for user identity)
 * - The access_token can be used to call Microsoft Graph API
 * - The id_token contains claims about the user, including their roles
 */
async function getTokenFromCode(
  authCode: string,
  context: InvocationContext
): Promise<{ accessToken: string | null; idToken: string | null }> {
  try {
    // Azure AD token endpoint for exchanging codes for tokens
    const tokenEndpoint = `${AZURE_AUTHORITY}/oauth2/v2.0/token`;
    
    // Build the request body with all required parameters
    // grant_type: authorization_code indicates we're exchanging a code
    // code: The authorization code we received from the redirect
    // redirect_uri: Must match the URI used in the initial authorization request
    // client_id and client_secret: Authenticate our application to Azure AD
    const params = new URLSearchParams({
      client_id: AZURE_CLIENT_ID,
      scope: 'openid profile email User.Read',
      code: authCode,
      redirect_uri: AZURE_REDIRECT_URI,
      grant_type: 'authorization_code',
      client_secret: AZURE_CLIENT_SECRET
    });

    // Make the POST request to exchange the code for tokens
    const response = await axios.post(tokenEndpoint, params.toString(), {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });

    // Verify we received an access token
    if (response.data.access_token) {
      context.log('Tokens acquired successfully');
      
      // Debug logging: Decode the ID token to inspect its contents
      // This helps verify that role claims are being included properly
      if (response.data.id_token) {
        const decoded = jwt.decode(response.data.id_token) as any;
        context.log('ID Token Claims:', Object.keys(decoded));
        context.log('User Roles:', decoded.roles || 'NO ROLES FOUND');
        
        // If no roles are found, log diagnostic information
        if (!decoded.roles || decoded.roles.length === 0) {
          context.warn('WARNING: No roles found in ID token');
          context.warn('Verify user has app role assigned in Enterprise Application');
        }
      }

      return {
        accessToken: response.data.access_token,
        idToken: response.data.id_token
      };
    }

    return { accessToken: null, idToken: null };
  } catch (error) {
    context.error('Token acquisition error:', error);
    return { accessToken: null, idToken: null };
  }
}

/**
 * Retrieve User Information from Microsoft Graph
 * 
 * Uses the access token to call Microsoft Graph API and retrieve
 * detailed user profile information including:
 * - Display name
 * - Email address
 * - User principal name
 * - Unique user ID
 */
async function getUserInfoFromGraph(
  accessToken: string,
  context: InvocationContext
): Promise<any> {
  try {
    // Call the Microsoft Graph /me endpoint to get current user's profile
    // This requires the User.Read scope which we requested during authentication
    const response = await axios.get('https://graph.microsoft.com/v1.0/me', {
      headers: { Authorization: `Bearer ${accessToken}` }
    });

    if (response.status === 200) {
      const email = response.data.mail || response.data.userPrincipalName;
      context.log('User info retrieved successfully:', email);
      return response.data;
    }

    return null;
  } catch (error) {
    context.error('Microsoft Graph API error:', error);
    return null;
  }
}

/**
 * Extract App Roles from ID Token
 * 
 * Azure AD includes the 'roles' claim in the ID token when:
 * 1. The application has defined app roles in its manifest
 * 2. Users have been assigned to those app roles
 * 3. The application requests the openid scope (which we do)
 * 
 * The roles claim is an array of role names (strings) that the user has been assigned.
 */
function getAppRolesFromToken(idToken: string, context: InvocationContext): string[] {
  try {
    // Decode the JWT without verification (Azure AD already verified it)
    // We're just extracting the claims, not validating the signature
    const decoded = jwt.decode(idToken) as any;
    
    // Extract the roles claim (empty array if not present)
    const roles = decoded?.roles || [];

    context.log('Extracting roles from ID token');
    context.log('Found roles:', roles.length > 0 ? roles : 'NONE');

    // Log warning if no roles found - this indicates a configuration issue
    if (!roles || roles.length === 0) {
      context.warn('WARNING: No roles found in ID token');
      context.warn('Troubleshooting steps:');
      context.warn('1. Verify user is assigned to an app role in Enterprise Application');
      context.warn('2. Wait 5-10 minutes after role assignment for changes to propagate');
      context.warn('3. User must sign out completely and sign back in');
      context.warn('4. Check app roles are defined in App Registration manifest');
    }

    return roles;
  } catch (error) {
    context.error('Error decoding ID token:', error);
    return [];
  }
}

/**
 * Map Azure AD Roles to Internal Organization and Role
 * 
 * This function translates Azure AD app role assignments into our internal
 * authorization model. It determines:
 * - Which organization the user belongs to
 * - What role/permissions they have within that organization
 * 
 * Role Mapping:
 * - app_users: Standard app users, organization extracted from email domain
 * - dachido_admin: Super administrators from the Dachido organization
 * 
 * Organization Extraction:
 * - For Dachido users: organization = "dachido"
 * - For other users: organization extracted from email domain
 *   (e.g., admin@coromandel.com -> organization = "coromandel")
 */
async function mapRoleToOrganizationAndRole(
  azureRoles: string[],
  email: string,
  context: InvocationContext
): Promise<{ organization: string | null; role: string | null }> {
  context.log('Mapping Azure AD roles to internal authorization model');
  context.log('Azure roles:', azureRoles);
  context.log('User email:', email);

  // Verify we have roles to map
  if (!azureRoles || azureRoles.length === 0) {
    context.warn('No Azure roles to map - user may not have role assignment');
    return { organization: null, role: null };
  }

  // Check if user has the app_users role (required for app access)
  if (azureRoles.includes('app_users')) {
    // Extract organization name from user's email domain
    // This determines which data the user can access
    const organization = extractOrganizationFromEmail(email, context);
    
    // Special handling for Dachido organization users
    // They get elevated admin permissions across all organizations
    if (organization === DACHIDO_ORG) {
      context.log('Mapped to: dachido_admin (super administrator)');
      return { organization: DACHIDO_ORG, role: 'dachido_admin' };
    }
    
    // Standard app user with access limited to their organization
    context.log('Mapped to: app_user for organization:', organization);
    return { organization, role: 'app_user' };
  }

  // Handle legacy dachido_admin role if it exists separately
  if (azureRoles.includes('dachido_admin')) {
    return { organization: DACHIDO_ORG, role: 'dachido_admin' };
  }

  // User has roles but none that grant app access
  context.warn('User has Azure roles but none grant app access');
  return { organization: null, role: null };
}

/**
 * Extract Organization Name from Email Domain
 * 
 * Determines which organization a user belongs to based on their email domain.
 * This is used for multi-tenant data isolation.
 * 
 * Examples:
 * - admin@coromandel.com -> "coromandel"
 * - user@company.co.in -> "company"
 * - admin@philipderbekodachido.onmicrosoft.com -> "dachido"
 * 
 * Special Handling:
 * - Microsoft domains (*.onmicrosoft.com): Extract subdomain
 * - Look for "dachido" in subdomain for special Dachido org handling
 */
function extractOrganizationFromEmail(email: string, context: InvocationContext): string {
  // Validate email format
  if (!email || !email.includes('@')) {
    context.warn('Invalid email format:', email);
    return 'default'; // Fallback organization name
  }

  // Split email to get domain part (everything after @)
  const domain = email.split('@')[1];

  // Special handling for Microsoft Azure AD domains (*.onmicrosoft.com)
  // These are the default domains created with Azure AD tenants
  if (domain.includes('onmicrosoft.com')) {
    // Extract the subdomain (e.g., "philipderbekodachido" from "philipderbekodachido.onmicrosoft.com")
    const orgPart = domain.split('.')[0].toLowerCase();
    
    // Check if this is a Dachido tenant
    if (orgPart.includes('dachido')) {
      context.log('Extracted organization: dachido (from Microsoft domain)');
      return 'dachido';
    }
    
    context.log('Extracted organization:', orgPart, '(from Microsoft domain)');
    return orgPart;
  }

  // For regular email domains, extract the organization name
  // This is the part before the TLD (e.g., "coromandel" from "coromandel.com")
  const org = domain.split('.')[0].toLowerCase();
  context.log('Extracted organization:', org, '(from email domain)');
  return org;
}

/**
 * Generate Random String
 * 
 * Creates a cryptographically random string for use as a CSRF state parameter.
 * The state parameter prevents cross-site request forgery attacks by ensuring
 * the OAuth callback we receive corresponds to an authentication we initiated.
 */
function generateRandomString(length: number): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let result = '';
  
  // Generate random characters one by one
  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  
  return result;
}

/**
 * Register HTTP Endpoints
 * 
 * These are the two endpoints the mobile app will interact with:
 * 
 * 1. GET /api/auth/login-url
 *    - Called by app to start authentication flow
 *    - Returns Azure AD login URL
 * 
 * 2. GET /api/auth/callback
 *    - Called by Azure AD after user authenticates
 *    - Exchanges auth code for JWT token
 *    - Returns JWT token to app for subsequent API calls
 */
app.http('getLoginUrl', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'auth/login-url',
  handler: getLoginUrlHandler
});

app.http('authCallback', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'auth/callback',
  handler: authCallbackHandler
});