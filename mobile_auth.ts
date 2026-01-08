/**
 * Mobile App Azure AD OAuth Authentication Client
 * 
 * This module handles the OAuth authentication flow for a React Native mobile app.
 * It coordinates with the Azure Functions backend to authenticate users via Microsoft Azure AD.
 * 
 * Authentication Flow:
 * 1. App requests login URL from backend
 * 2. App opens Azure AD login in browser/webview
 * 3. User authenticates with Microsoft credentials
 * 4. Azure AD redirects back with auth code
 * 5. Backend exchanges code for JWT token
 * 6. App stores JWT token for subsequent API calls
 */

import AsyncStorage from '@react-native-async-storage/async-storage';
import { Linking } from 'react-native';
import * as WebBrowser from 'expo-web-browser'; // For Expo apps
// OR import InAppBrowser from 'react-native-inappbrowser-reborn'; // For vanilla React Native

/**
 * Configuration
 * Updated with your Azure Function App URL
 */
const API_BASE_URL = 'https://fieldforce-dashboard.azurewebsites.net/api';

/**
 * Storage keys for persisting authentication state
 */
const STORAGE_KEYS = {
  AUTH_TOKEN: '@auth_token',           // JWT token for API authentication
  USER_INFO: '@user_info',             // Cached user information
  AUTH_STATE: '@auth_state'            // OAuth state parameter for CSRF protection
};

/**
 * Authentication Response Interface
 * Matches the AuthResponse type from the backend
 */
interface AuthResponse {
  UserID: string;                      // JWT token
  configuration?: {
    maxRecordingLength?: number;
    maxFileSize?: number;
    supportedFormats?: string[];
  };
}

/**
 * User Information Interface
 * Contains decoded JWT payload data
 */
interface UserInfo {
  userId: string;
  username: string;
  name: string;
  organization: string;
  role: string;
  companyId: string;
  exp: number;                         // Token expiration timestamp
  iat: number;                         // Token issued at timestamp
}

/**
 * Authentication Service Class
 * Handles all authentication-related operations for the mobile app
 */
class AuthService {
  /**
   * Check if user is currently authenticated
   * 
   * Verifies:
   * 1. JWT token exists in storage
   * 2. Token has not expired
   */
  async isAuthenticated(): Promise<boolean> {
    try {
      const token = await this.getToken();
      
      if (!token) {
        return false;
      }

      // Decode JWT to check expiration
      const userInfo = this.decodeToken(token);
      
      if (!userInfo) {
        return false;
      }

      // Check if token has expired
      // exp is in seconds, Date.now() is in milliseconds
      const currentTime = Math.floor(Date.now() / 1000);
      
      if (userInfo.exp < currentTime) {
        console.log('Token has expired, user needs to re-authenticate');
        await this.logout(); // Clear expired token
        return false;
      }

      return true;
    } catch (error) {
      console.error('Error checking authentication status:', error);
      return false;
    }
  }

  /**
   * Start the OAuth Login Flow
   * 
   * Steps:
   * 1. Request login URL from backend
   * 2. Store state parameter for CSRF protection
   * 3. Open Azure AD login in browser/webview
   * 4. Wait for callback with authorization code
   * 5. Exchange code for JWT token
   * 6. Store token and user info
   */
  async login(): Promise<{ success: boolean; error?: string }> {
    try {
      console.log('Starting Azure AD authentication flow');

      // Step 1: Get the Azure AD login URL from our backend
      // The backend generates this URL with all required OAuth parameters
      const loginUrlResponse = await fetch(`${API_BASE_URL}/auth/login-url`, {
        method: 'GET',
        headers: {
          'Content-Type': 'application/json'
        }
      });

      if (!loginUrlResponse.ok) {
        throw new Error('Failed to get login URL from server');
      }

      const { loginUrl, state } = await loginUrlResponse.json();

      // Step 2: Store the state parameter
      // We'll verify this matches when we receive the callback
      // This prevents CSRF attacks
      await AsyncStorage.setItem(STORAGE_KEYS.AUTH_STATE, state);

      console.log('Opening Azure AD login page');

      // Step 3: Open the Azure AD login page in a browser or in-app webview
      // For Expo apps, use WebBrowser
      const result = await WebBrowser.openAuthSessionAsync(
        loginUrl,
        `${API_BASE_URL}/auth/callback` // Redirect URL
      );

      // For vanilla React Native with InAppBrowser:
      // const result = await InAppBrowser.openAuth(
      //   loginUrl,
      //   `${API_BASE_URL}/auth/callback`,
      //   {
      //     ephemeralWebSession: false, // Use system browser cookies
      //     showTitle: false,
      //     enableUrlBarHiding: true,
      //     enableDefaultShare: false
      //   }
      // );

      // Step 4: Check if user completed the authentication
      if (result.type === 'cancel') {
        console.log('User cancelled authentication');
        return { success: false, error: 'Authentication cancelled' };
      }

      if (result.type === 'dismiss') {
        console.log('User dismissed authentication');
        return { success: false, error: 'Authentication dismissed' };
      }

      // Step 5: Extract the callback URL
      // After successful authentication, Azure AD redirects to our callback URL
      // with the authorization code in the query parameters
      const callbackUrl = result.type === 'success' ? result.url : null;

      if (!callbackUrl) {
        throw new Error('No callback URL received');
      }

      console.log('Received callback from Azure AD');

      // Step 6: Parse the authorization code and state from callback URL
      const params = this.parseCallbackUrl(callbackUrl);

      if (params.error) {
        throw new Error(`OAuth error: ${params.error}`);
      }

      // Step 7: Verify state parameter matches (CSRF protection)
      const storedState = await AsyncStorage.getItem(STORAGE_KEYS.AUTH_STATE);
      
      if (params.state !== storedState) {
        throw new Error('State parameter mismatch - possible CSRF attack');
      }

      // Step 8: Make a direct request to the callback endpoint
      // This exchanges the authorization code for a JWT token
      const tokenResponse = await fetch(
        `${API_BASE_URL}/auth/callback?code=${params.code}&state=${params.state}`,
        {
          method: 'GET',
          headers: {
            'Content-Type': 'application/json'
          }
        }
      );

      if (!tokenResponse.ok) {
        const errorData = await tokenResponse.json();
        throw new Error(errorData.error || 'Failed to exchange code for token');
      }

      const authResponse: AuthResponse = await tokenResponse.json();

      // Step 9: Store the JWT token
      await this.setToken(authResponse.UserID);

      // Step 10: Decode and store user information
      const userInfo = this.decodeToken(authResponse.UserID);
      if (userInfo) {
        await AsyncStorage.setItem(STORAGE_KEYS.USER_INFO, JSON.stringify(userInfo));
      }

      // Clean up: Remove the state parameter from storage
      await AsyncStorage.removeItem(STORAGE_KEYS.AUTH_STATE);

      console.log('Authentication successful');
      return { success: true };

    } catch (error) {
      console.error('Authentication error:', error);
      
      // Clean up on error
      await AsyncStorage.removeItem(STORAGE_KEYS.AUTH_STATE);
      
      return {
        success: false,
        error: error instanceof Error ? error.message : 'Authentication failed'
      };
    }
  }

  /**
   * Logout User
   * 
   * Clears all authentication data from device storage
   * User will need to authenticate again to access the app
   */
  async logout(): Promise<void> {
    try {
      console.log('Logging out user');
      
      // Remove all authentication-related data from storage
      await AsyncStorage.multiRemove([
        STORAGE_KEYS.AUTH_TOKEN,
        STORAGE_KEYS.USER_INFO,
        STORAGE_KEYS.AUTH_STATE
      ]);
      
      console.log('Logout successful');
    } catch (error) {
      console.error('Error during logout:', error);
    }
  }

  /**
   * Get Stored JWT Token
   * 
   * Retrieves the JWT token from secure storage
   * This token should be included in the Authorization header of API requests
   */
  async getToken(): Promise<string | null> {
    try {
      return await AsyncStorage.getItem(STORAGE_KEYS.AUTH_TOKEN);
    } catch (error) {
      console.error('Error retrieving token:', error);
      return null;
    }
  }

  /**
   * Store JWT Token
   * 
   * Saves the JWT token to secure storage
   * This token will be used for authenticating API requests
   */
  private async setToken(token: string): Promise<void> {
    try {
      await AsyncStorage.setItem(STORAGE_KEYS.AUTH_TOKEN, token);
    } catch (error) {
      console.error('Error storing token:', error);
      throw error;
    }
  }

  /**
   * Get Cached User Information
   * 
   * Retrieves user information from storage
   * This avoids needing to decode the JWT token every time
   */
  async getUserInfo(): Promise<UserInfo | null> {
    try {
      const userInfoString = await AsyncStorage.getItem(STORAGE_KEYS.USER_INFO);
      
      if (!userInfoString) {
        return null;
      }

      return JSON.parse(userInfoString) as UserInfo;
    } catch (error) {
      console.error('Error retrieving user info:', error);
      return null;
    }
  }

  /**
   * Decode JWT Token
   * 
   * Extracts user information from the JWT payload
   * Note: This does not verify the token signature - the backend handles that
   * We're only decoding to read the claims
   */
  private decodeToken(token: string): UserInfo | null {
    try {
      // JWT has three parts separated by dots: header.payload.signature
      // We only need the payload (middle part)
      const parts = token.split('.');
      
      if (parts.length !== 3) {
        console.error('Invalid JWT format');
        return null;
      }

      // The payload is base64url encoded
      // Base64url is like base64 but uses - and _ instead of + and /
      const payload = parts[1];
      
      // Convert base64url to base64
      const base64 = payload.replace(/-/g, '+').replace(/_/g, '/');
      
      // Decode base64 to string
      const jsonString = atob(base64);
      
      // Parse JSON to get the claims
      const claims = JSON.parse(jsonString);
      
      return claims as UserInfo;
    } catch (error) {
      console.error('Error decoding token:', error);
      return null;
    }
  }

  /**
   * Parse OAuth Callback URL
   * 
   * Extracts the authorization code and state from the callback URL query parameters
   * Azure AD redirects to our callback URL with these parameters after authentication
   */
  private parseCallbackUrl(url: string): {
    code?: string;
    state?: string;
    error?: string;
    error_description?: string;
  } {
    try {
      // Parse the URL to extract query parameters
      const urlObj = new URL(url);
      const params = new URLSearchParams(urlObj.search);

      return {
        code: params.get('code') || undefined,
        state: params.get('state') || undefined,
        error: params.get('error') || undefined,
        error_description: params.get('error_description') || undefined
      };
    } catch (error) {
      console.error('Error parsing callback URL:', error);
      return { error: 'Invalid callback URL' };
    }
  }

  /**
   * Make Authenticated API Request
   * 
   * Helper method to make API requests with the JWT token
   * Automatically includes the Authorization header with the token
   * Handles token expiration and redirects to login if needed
   */
  async authenticatedFetch(
    endpoint: string,
    options: RequestInit = {}
  ): Promise<Response> {
    try {
      // Get the stored JWT token
      const token = await this.getToken();

      if (!token) {
        throw new Error('No authentication token available');
      }

      // Add the Authorization header with the Bearer token
      const headers = {
        ...options.headers,
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json'
      };

      // Make the API request with authentication
      const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        ...options,
        headers
      });

      // Check if the token has expired (401 Unauthorized)
      if (response.status === 401) {
        console.log('Token expired or invalid, logging out');
        await this.logout();
        throw new Error('Authentication expired. Please log in again.');
      }

      return response;
    } catch (error) {
      console.error('Authenticated fetch error:', error);
      throw error;
    }
  }
}

/**
 * Export a singleton instance of the auth service
 * This ensures we have a single auth state throughout the app
 */
export const authService = new AuthService();

/**
 * Example Usage in React Native Components
 */

// Login Screen Component
export const LoginScreen = () => {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleLogin = async () => {
    setLoading(true);
    setError(null);

    // Initiate the OAuth login flow
    const result = await authService.login();

    setLoading(false);

    if (result.success) {
      // Navigate to main app screen
      // navigation.navigate('Home');
      console.log('Login successful!');
    } else {
      // Show error to user
      setError(result.error || 'Login failed');
    }
  };

  return (
    // Your login UI here
    // Include a "Sign in with Microsoft" button that calls handleLogin
    <></>
  );
};

// Protected API Call Example
export const ExampleApiCall = async () => {
  try {
    // Make an authenticated request to upload a recording
    const response = await authService.authenticatedFetch('/recordings/upload', {
      method: 'POST',
      body: JSON.stringify({
        audioData: 'base64_encoded_audio',
        duration: 120,
        format: 'mp3'
      })
    });

    if (!response.ok) {
      throw new Error('Upload failed');
    }

    const data = await response.json();
    console.log('Upload successful:', data);
    
    return data;
  } catch (error) {
    console.error('API call failed:', error);
    
    // If authentication error, user needs to log in again
    if (error.message.includes('Authentication expired')) {
      // Navigate to login screen
      // navigation.navigate('Login');
    }
    
    throw error;
  }
};

// App Initialization - Check Auth Status
export const useAuthCheck = () => {
  const [isAuthenticated, setIsAuthenticated] = useState<boolean | null>(null);

  useEffect(() => {
    const checkAuth = async () => {
      // Check if user is already authenticated
      const authenticated = await authService.isAuthenticated();
      setIsAuthenticated(authenticated);

      if (!authenticated) {
        // Navigate to login screen
        // navigation.navigate('Login');
      }
    };

    checkAuth();
  }, []);

  return isAuthenticated;
};

// Logout Example
export const LogoutButton = () => {
  const handleLogout = async () => {
    await authService.logout();
    // Navigate to login screen
    // navigation.navigate('Login');
  };

  return (
    // Your logout button UI here
    <></>
  );
};

// Get User Info Example
export const UserProfile = () => {
  const [userInfo, setUserInfo] = useState<UserInfo | null>(null);

  useEffect(() => {
    const loadUserInfo = async () => {
      const info = await authService.getUserInfo();
      setUserInfo(info);
    };

    loadUserInfo();
  }, []);

  // Display user information
  // userInfo?.name, userInfo?.username, userInfo?.organization, etc.
  
  return <></>;
};