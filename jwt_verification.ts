/**
 * JWT Authentication Middleware for Azure Functions
 * 
 * This middleware verifies JWT tokens issued by the authentication service
 * and extracts user information for use in protected endpoints.
 * 
 * Usage:
 * - Wrap your handler function with requireAuth() to protect endpoints
 * - Access authenticated user info via context.req.user
 */

import { HttpRequest, InvocationContext } from "@azure/functions";
import * as jwt from 'jsonwebtoken';

/**
 * JWT Secret Key
 * This must match the JWT_SECRET used in the authentication service
 * Store this securely in Azure Function App Settings
 */
const JWT_SECRET = process.env.JWT_SECRET;

/**
 * User Information Interface
 * Represents the authenticated user's information extracted from JWT
 */
export interface AuthenticatedUser {
  userId: string;              // Unique user identifier from Azure AD
  username: string;            // User's email address
  name: string;                // User's display name
  organization: string;        // Organization the user belongs to
  role: string;                // User's role (app_user, dachido_admin, etc.)
  companyId: string;           // Company identifier (same as organization)
  exp: number;                 // Token expiration timestamp
  iat: number;                 // Token issued at timestamp
}

/**
 * Extended HTTP Request with User Information
 * Adds the authenticated user to the request object
 */
export interface AuthenticatedRequest extends HttpRequest {
  user?: AuthenticatedUser;
}

/**
 * Verify JWT Token
 * 
 * Validates the JWT token signature and expiration
 * Returns the decoded payload if valid, null if invalid
 */
function verifyToken(token: string): AuthenticatedUser | null {
  try {
    // Verify the token signature and check expiration
    // jwt.verify() throws an error if token is invalid or expired
    const decoded = jwt.verify(token, JWT_SECRET) as AuthenticatedUser;
    
    return decoded;
  } catch (error) {
    // Token is invalid, expired, or malformed
    if (error instanceof jwt.TokenExpiredError) {
      console.error('JWT token has expired');
    } else if (error instanceof jwt.JsonWebTokenError) {
      console.error('Invalid JWT token:', error.message);
    } else {
      console.error('JWT verification error:', error);
    }
    
    return null;
  }
}

/**
 * Extract Token from Authorization Header
 * 
 * Looks for the token in the Authorization header
 * Expected format: "Authorization: Bearer <token>"
 */
function extractToken(request: HttpRequest): string | null {
  // Get the Authorization header
  const authHeader = request.headers.get('Authorization') || request.headers.get('authorization');
  
  if (!authHeader) {
    return null;
  }

  // Check if header follows "Bearer <token>" format
  const parts = authHeader.split(' ');
  
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    console.error('Invalid Authorization header format. Expected: Bearer <token>');
    return null;
  }

  // Return the token part (after "Bearer ")
  return parts[1];
}

/**
 * Authentication Middleware
 * 
 * This is a higher-order function that wraps Azure Function handlers
 * to add authentication checks. It:
 * 1. Extracts JWT token from Authorization header
 * 2. Verifies token signature and expiration
 * 3. Attaches user information to the request
 * 4. Returns 401 if authentication fails
 * 
 * Usage:
 * ```typescript
 * export async function myProtectedHandler(
 *   request: AuthenticatedRequest,
 *   context: InvocationContext
 * ): Promise<HttpResponseInit> {
 *   // Access authenticated user info
 *   const user = request.user;
 *   context.log('User:', user.username, 'Organization:', user.organization);
 *   
 *   // Your handler logic here
 * }
 * 
 * app.http('myProtectedEndpoint', {
 *   methods: ['GET', 'POST'],
 *   authLevel: 'anonymous',
 *   route: 'protected',
 *   handler: requireAuth(myProtectedHandler)
 * });
 * ```
 */
export function requireAuth(
  handler: (request: AuthenticatedRequest, context: InvocationContext) => Promise<any>
) {
  return async (request: HttpRequest, context: InvocationContext) => {
    context.log('Authentication middleware started');

    // Step 1: Extract JWT token from Authorization header
    const token = extractToken(request);

    if (!token) {
      context.warn('No authentication token provided');
      return {
        status: 401,
        jsonBody: {
          error: 'Authentication required',
          message: 'No token provided. Include Authorization header with Bearer token.'
        }
      };
    }

    // Step 2: Verify the token
    const user = verifyToken(token);

    if (!user) {
      context.warn('Invalid or expired authentication token');
      return {
        status: 401,
        jsonBody: {
          error: 'Authentication failed',
          message: 'Invalid or expired token. Please log in again.'
        }
      };
    }

    // Step 3: Attach user information to the request
    // This makes user info available throughout the handler
    const authenticatedRequest = request as AuthenticatedRequest;
    authenticatedRequest.user = user;

    context.log('User authenticated:', user.username, 'Role:', user.role, 'Org:', user.organization);

    // Step 4: Call the original handler with authenticated request
    try {
      return await handler(authenticatedRequest, context);
    } catch (error) {
      context.error('Handler error:', error);
      return {
        status: 500,
        jsonBody: {
          error: 'Internal server error',
          message: 'An error occurred processing your request'
        }
      };
    }
  };
}

/**
 * Role-Based Authorization Middleware
 * 
 * Extends requireAuth to also check if user has required role(s)
 * Use this when specific endpoints should only be accessible to certain roles
 * 
 * Usage:
 * ```typescript
 * // Only dachido_admins can access
 * app.http('adminOnlyEndpoint', {
 *   methods: ['GET'],
 *   authLevel: 'anonymous',
 *   route: 'admin/users',
 *   handler: requireRole(['dachido_admin'], myAdminHandler)
 * });
 * 
 * // Both app_user and dachido_admin can access
 * app.http('userEndpoint', {
 *   methods: ['POST'],
 *   authLevel: 'anonymous',
 *   route: 'recordings',
 *   handler: requireRole(['app_user', 'dachido_admin'], myRecordingHandler)
 * });
 * ```
 */
export function requireRole(
  allowedRoles: string[],
  handler: (request: AuthenticatedRequest, context: InvocationContext) => Promise<any>
) {
  // First wrap with authentication middleware
  return requireAuth(async (request: AuthenticatedRequest, context: InvocationContext) => {
    // User is authenticated at this point (requireAuth ensures this)
    const user = request.user!;

    // Check if user's role is in the allowed roles list
    if (!allowedRoles.includes(user.role)) {
      context.warn(`Access denied for user ${user.username} with role ${user.role}`);
      context.warn(`Required roles: ${allowedRoles.join(', ')}`);
      
      return {
        status: 403,
        jsonBody: {
          error: 'Access denied',
          message: `This endpoint requires one of the following roles: ${allowedRoles.join(', ')}`,
          userRole: user.role
        }
      };
    }

    context.log(`Authorization successful: User ${user.username} has required role ${user.role}`);

    // User has required role, proceed to handler
    return await handler(request, context);
  });
}

/**
 * Organization Access Control
 * 
 * Check if user can access data for a specific organization
 * Rules:
 * - dachido_admin can access all organizations
 * - Regular users can only access their own organization
 */
export function canAccessOrganization(user: AuthenticatedUser, targetOrganization: string): boolean {
  // Dachido admins have access to all organizations
  if (user.role === 'dachido_admin' && user.organization === 'dachido') {
    return true;
  }

  // Regular users can only access their own organization
  return user.organization === targetOrganization;
}

/**
 * Organization-Based Authorization Middleware
 * 
 * Ensures user can only access data for their own organization
 * (unless they're a dachido_admin)
 * 
 * The organization to check is extracted from the request
 * (either from URL parameter, query string, or request body)
 * 
 * Usage:
 * ```typescript
 * app.http('getRecordings', {
 *   methods: ['GET'],
 *   authLevel: 'anonymous',
 *   route: 'organizations/{organization}/recordings',
 *   handler: requireOrganizationAccess(
 *     (req) => req.params.organization, // Extract org from URL parameter
 *     myRecordingsHandler
 *   )
 * });
 * ```
 */
export function requireOrganizationAccess(
  getOrganization: (request: AuthenticatedRequest) => string,
  handler: (request: AuthenticatedRequest, context: InvocationContext) => Promise<any>
) {
  // First wrap with authentication middleware
  return requireAuth(async (request: AuthenticatedRequest, context: InvocationContext) => {
    // User is authenticated at this point
    const user = request.user!;

    // Extract the target organization from the request
    const targetOrganization = getOrganization(request);

    // Check if user can access this organization
    if (!canAccessOrganization(user, targetOrganization)) {
      context.warn(
        `Access denied: User ${user.username} from ${user.organization} ` +
        `attempted to access ${targetOrganization}`
      );
      
      return {
        status: 403,
        jsonBody: {
          error: 'Access denied',
          message: `You do not have permission to access data for organization: ${targetOrganization}`,
          userOrganization: user.organization
        }
      };
    }

    context.log(`Organization access granted: ${user.username} accessing ${targetOrganization}`);

    // User has access to this organization, proceed to handler
    return await handler(request, context);
  });
}

/**
 * Example: Protected Endpoint with Authentication
 * 
 * This shows how to use the middleware in a real endpoint
 */
import { app, HttpResponseInit } from "@azure/functions";

async function uploadRecordingHandler(
  request: AuthenticatedRequest,
  context: InvocationContext
): Promise<HttpResponseInit> {
  // The user is already authenticated at this point
  // Access user information from request.user
  const user = request.user!;
  
  context.log('Processing recording upload for user:', user.username);
  context.log('User organization:', user.organization);
  context.log('User role:', user.role);

  try {
    // Parse request body
    const body = await request.json() as any;

    // Validate the user can only upload for their own organization
    // (This check is redundant if you're using requireOrganizationAccess)
    if (!canAccessOrganization(user, body.organization)) {
      return {
        status: 403,
        jsonBody: {
          error: 'You can only upload recordings for your own organization'
        }
      };
    }

    // Your recording upload logic here
    // Save to storage with organization context
    // const recordingId = await saveRecording(body.audioData, user.organization);

    return {
      status: 200,
      jsonBody: {
        message: 'Recording uploaded successfully',
        // recordingId: recordingId,
        organization: user.organization
      }
    };
  } catch (error) {
    context.error('Upload error:', error);
    return {
      status: 500,
      jsonBody: { error: 'Failed to upload recording' }
    };
  }
}

// Register the endpoint with authentication middleware
app.http('uploadRecording', {
  methods: ['POST'],
  authLevel: 'anonymous',
  route: 'recordings/upload',
  handler: requireAuth(uploadRecordingHandler) // Wrap with authentication
});

/**
 * Example: Admin-Only Endpoint
 * 
 * This endpoint can only be accessed by dachido_admin users
 */
async function listAllOrganizationsHandler(
  request: AuthenticatedRequest,
  context: InvocationContext
): Promise<HttpResponseInit> {
  const user = request.user!;
  
  context.log('Admin listing all organizations');

  // Your logic to retrieve all organizations
  // const organizations = await getAllOrganizations();

  return {
    status: 200,
    jsonBody: {
      // organizations: organizations,
      requestedBy: user.username
    }
  };
}

// Only dachido_admin can access this endpoint
app.http('listAllOrganizations', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'admin/organizations',
  handler: requireRole(['dachido_admin'], listAllOrganizationsHandler)
});

/**
 * Example: Organization-Specific Endpoint
 * 
 * This endpoint allows users to access only their organization's data
 * Dachido admins can access any organization
 */
async function getOrganizationRecordingsHandler(
  request: AuthenticatedRequest,
  context: InvocationContext
): Promise<HttpResponseInit> {
  const user = request.user!;
  const organization = request.params.organization;
  
  context.log(`Retrieving recordings for organization: ${organization}`);

  // Your logic to retrieve recordings for the organization
  // const recordings = await getRecordingsByOrganization(organization);

  return {
    status: 200,
    jsonBody: {
      organization: organization,
      // recordings: recordings,
      retrievedBy: user.username
    }
  };
}

// Ensure user can only access their own organization's data
app.http('getOrganizationRecordings', {
  methods: ['GET'],
  authLevel: 'anonymous',
  route: 'organizations/{organization}/recordings',
  handler: requireOrganizationAccess(
    (req) => req.params.organization, // Extract organization from URL
    getOrganizationRecordingsHandler
  )
});