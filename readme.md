# Azure AD Authentication Setup Guide for Mobile App

## Overview

This guide walks through setting up Azure AD authentication for the mobile app, replacing the current username/password system.

## Prerequisites

* Azure AD tenant (same one used for dashboard)
* Azure Function App deployed
* Mobile app (React Native or Expo)

## Step 1: Azure AD App Registration Configuration

### Add App Role for Mobile Users

1. Go to **Azure Portal** → **Azure Active Directory** → **App registrations**
2. Select your existing app registration (same one used for dashboard)
3. Go to **App roles** → **Create app role**

**Create the following app role:**

```
Display name: App Users
Value: app_users
Description: Users who can access the mobile application
Allowed member types: Users/Groups
```

### Configure Redirect URI for Mobile App

1. In the same App registration, go to **Authentication**
2. Click **Add a platform** → **Mobile and desktop applications**
3. Add your custom redirect URI (or use the suggested one):

```
   myapp://auth/callback
```

4. Enable **ID tokens** checkbox (this is important for getting roles in the token)

---

## Step 2: Azure Function App Configuration

### Add Environment Variables

In your Azure Function App settings, add these environment variables:

bash

```bash
# Azure AD Configuration (should already exist from dashboard setup)
AZURE_CLIENT_ID=your-client-id-here
AZURE_CLIENT_SECRET=your-client-secret-here
AZURE_TENANT_ID=your-tenant-id-here

# New: Mobile app specific redirect URI
AZURE_APP_REDIRECT_URI=myapp://auth/callback

# JWT Configuration
JWT_SECRET=your-super-secret-jwt-key-change-in-production
```

**Important:** The `JWT_SECRET` should be a strong, random string. Generate one using:

bash

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

### Deploy the New Authentication Functions

1. Add the new authentication handler code to your Azure Functions project
2. Install required dependency:

bash

```bash
   npm install axios
```

3. Deploy to Azure:

bash

```bash
   func azure functionapp publish your-function-app-name
```

### Remove Old Authentication Endpoint (Optional)

The old `/api/authenticate` endpoint that used password/salt can be:

* Removed entirely (if no legacy clients need it)
* Kept temporarily during migration period
* Deprecated with a notice to upgrade

---

## Step 3: Assign Users to App Role

### For Individual Users

1. Go to **Azure Portal** → **Azure Active Directory** → **Enterprise applications**
2. Find your application in the list
3. Go to **Users and groups** → **Add user/group**
4. Select the user(s) you want to grant app access
5. Select the **app\_users** role
6. Click **Assign**

### For Groups (Recommended for larger deployments)

1. Create a security group in Azure AD (e.g., "Mobile App Users")
2. Add users to this group
3. Assign the entire group to the **app\_users** role
4. Future users can be added to the group without individual role assignment

**Important Notes:**

* It takes 5-10 minutes for role assignments to propagate
* Users must sign out completely and sign back in after role assignment
* Check role assignment by looking at the ID token (debug logging in the backend)

---

## Step 4: Mobile App Integration

### Install Required Packages

For **Expo** apps:

bash

```bash
npm install @react-native-async-storage/async-storage expo-web-browser
```

For **vanilla React Native**:

bash

```bash
npm install @react-native-async-storage/async-storage react-native-inappbrowser-reborn
```

### Update Configuration

In your mobile app, update the API base URL:

typescript

```typescript
const API_BASE_URL = 'https://your-function-app.azurewebsites.net/api';
```

### Implement Authentication Flow

Use the provided `AuthService` class (see Mobile App OAuth Client artifact):

1. **Login Screen:** Call `authService.login()` when user taps "Sign in with Microsoft"
2. **App Initialization:** Check `authService.isAuthenticated()` on app startup
3. **API Calls:** Use `authService.authenticatedFetch()` for all protected endpoints
4. **Logout:** Call `authService.logout()` to clear credentials

### Update Existing API Calls

**Before (old password-based auth):**

typescript

```typescript
const response = await fetch(`${API_BASE_URL}/recordings/upload`, {
  method: 'POST',
  headers: {
    'Authorization': `Bearer ${userId}`, // Old token from password auth
    'Content-Type': 'application/json'
  },
  body: JSON.stringify(data)
});
```

**After (Azure AD auth):**

typescript

```typescript
const response = await authService.authenticatedFetch('/recordings/upload', {
  method: 'POST',
  body: JSON.stringify(data)
});
```

---

## Step 5: Update Backend Endpoints

### Protect the Endpoints with Middleware

Replace the old authentication checks with the new JWT middleware:

**Before:**

typescript

```typescript
export async function uploadRecordingHandler(
  request: HttpRequest,
  context: InvocationContext
): Promise<HttpResponseInit> {
  // Old: Manual token validation
  const token = request.headers.get('Authorization');
  // ... manual validation logic ...
}
```

**After:**

typescript

```typescript
export async function uploadRecordingHandler(
  request: AuthenticatedRequest,
  context: InvocationContext
): Promise<HttpResponseInit> {
  // User is already authenticated
  const user = request.user!;
  
  // Access user info directly
  context.log('User:', user.username);
  context.log('Organization:', user.organization);
  context.log('Role:', user.role);
  
  // Your handler logic here
}

app.http('uploadRecording', {
  methods: ['POST'],
  authLevel: 'anonymous',
  route: 'recordings/upload',
  handler: requireAuth(uploadRecordingHandler) // Add authentication
});
```

---

## Step 6: Testing the Integration

### Test Authentication Flow

1. **Clear app data** on your mobile device (to start fresh)
2. **Launch the app** and tap "Sign in with Microsoft"
3. **Authenticate** with your Microsoft credentials
4. **Verify** you're redirected back to the app with a valid token

### Verify Backend Logs

Check your Azure Function logs to verify:

```
- Tokens acquired successfully
- ID Token Claims: [...roles...]
- User Roles: ["app_users"]
- User authenticated: user@company.com Role: app_user Org: company
```

### Test API Calls

1. **Make an authenticated API call** (e.g., upload a recording)
2. **Check logs** to see user information is correctly extracted
3. **Test organization isolation** - verify users can only access their org's data

### Test Role-Based Access

1. **Try accessing admin endpoints** as a regular app user (should fail with 403)
2. **Try accessing as dachido\_admin** (should succeed)

---

## Step 7: Migration Strategy

### Recommended Approach: Soft Migration

Keep both authentication systems running temporarily:

1. **Deploy new Azure AD endpoints** alongside old password auth
2. **Update mobile app** to use new authentication
3. **Test thoroughly** with internal users
4. **Roll out to all users** via app update
5. **Monitor for issues** for 1-2 weeks
6. **Deprecate old auth endpoint** after confirming all users migrated

### Force Migration (Alternative)

1. **Deploy new authentication** and remove old endpoint
2. **Force app update** for all users
3. **All users re-authenticate** with Microsoft credentials

---

## Common Issues and Solutions

### Issue: "No roles found in ID token"

**Solution:**

* Verify user is assigned to **app\_users** role in Enterprise Application
* Wait 5-10 minutes after assignment
* User must sign out completely and sign back in
* Clear browser cache/cookies

### Issue: "State parameter mismatch"

**Solution:**

* This is a CSRF protection error
* Verify redirect URI in Azure AD exactly matches the one in your app
* Check that state is being stored and retrieved correctly in AsyncStorage

### Issue: "Failed to exchange code for token"

**Solution:**

* Verify `AZURE_CLIENT_SECRET` is correct in Function App settings
* Check redirect URI matches exactly (including http/https, trailing slashes)
* Ensure token endpoint URL is correct

### Issue: "Token expired"

**Solution:**

* Token lifetime is set to 30 days by default
* User needs to log in again
* App should detect 401 errors and redirect to login

### Issue: "User can access wrong organization's data"

**Solution:**

* Verify you're using `requireOrganizationAccess` middleware
* Check organization extraction from email is working correctly
* Verify organization is being stored in JWT correctly
