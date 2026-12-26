I want to add ONLY ONE NEW FEATURE to my existing project:

FEATURE:
Secure API Key Vault and Lifecycle Monitoring

Do NOT modify or rebuild the existing API contract analysis, API security analysis, consumer impact analysis, runtime validation, or other existing modules unless required to integrate this feature.

The new feature should allow users to securely store, manage, analyse, and monitor multiple API keys directly through the VS Code extension.

==================================================
1. FEATURE OBJECTIVE
==================================================

Build a secure API Key Management module where an authenticated user can:

- Add multiple API keys
- Give each key a provider/name
- Add a description
- Add an optional expiry date
- Add optional scope/permission information
- View stored keys
- Retrieve a key when explicitly requested
- Edit key metadata
- Delete stored keys
- Search/filter keys
- See the security status of each key
- Receive notifications when keys are approaching expiry
- Receive notifications when keys have expired

The feature must be functional, not a UI mockup.

==================================================
2. SECURITY REQUIREMENTS
==================================================

This is a security-sensitive feature.

NEVER store API keys as plaintext.

Use proper encryption provided by a standard, well-tested cryptographic library.

Do NOT create a custom encryption algorithm.

Basic architecture:

User enters API key
        ↓
Encryption
        ↓
Encrypted storage
        ↓
Authenticated access
        ↓
Decryption only when explicitly requested

The normal dashboard must display:

sk-••••••••••••••••

instead of the complete secret.

API keys must never appear in:

- Console logs
- Error messages
- Git commits
- Debug output
- Normal API responses
- Notifications

Never include real API keys in the test project.

Use fake test credentials only.

==================================================
3. AUTHENTICATION
==================================================

Add authentication specifically for accessing the API Key Vault.

Implement:

- Login
- Logout
- Protected vault access
- Password hashing
- Session/token handling

Never store plaintext passwords.

Keep USER AUTHENTICATION separate from API KEY AUTHENTICATION.

User authentication:
User → API-Sentinel

API key:
API-Sentinel → External API

Document this distinction.

==================================================
4. API KEY DATABASE
==================================================

Add only the database structures required for this feature.

Store metadata such as:

- ID
- Provider
- Name
- Description
- Encrypted key
- Created date
- Updated date
- Expiry date
- Scope/permissions
- Status

Do NOT store the plaintext API key.

Create appropriate database models and migrations/schema.

==================================================
5. API KEY VAULT UI
==================================================

Add an "API Keys" section to the existing application.

The page should contain:

API KEY VAULT

[ + Add API Key ]

----------------------------------------

Provider       Name          Status
GitHub         Production    ACTIVE
Stripe         Development   EXPIRING
Custom API     Testing       NO EXPIRY

----------------------------------------

When the user selects a key:

Provider:
GitHub

Name:
Production

Key:
••••••••••••••••

Expiry:
12 Oct 2026

Scopes:
repo, read:user

Security:
Encrypted ✓
Source Exposure ✓
Expiry ⚠

Actions:

[Reveal/Copy Key]
[Edit]
[Delete]

The complete key must NOT be visible by default.

==================================================
6. ADD API KEY
==================================================

Create a form:

Provider
Name
API Key
Description
Expiry Date
Scopes/Permissions

Example:

Provider:
GitHub

Name:
Production

API Key:
[••••••••••••••••]

Expiry:
[12/10/2026]

Scopes:
[repo, read:user]

[Save Securely]

Before saving:

- Validate required fields
- Encrypt the API key
- Store only the encrypted value
- Clear the plaintext value from unnecessary application state as soon as practical

==================================================
7. KEY RETRIEVAL
==================================================

When the user chooses:

[Reveal/Copy Key]

require an authenticated action.

Do NOT automatically reveal keys when opening the dashboard.

The interface should:

1. Ask for authentication/re-authentication where appropriate.
2. Retrieve the encrypted key.
3. Decrypt it only when necessary.
4. Allow the user to copy/reveal it.
5. Avoid logging or persisting the plaintext unnecessarily.

Make the security trade-offs explicit in SECURITY.md.

==================================================
8. API KEY SECURITY ANALYSIS
==================================================

Create a security analysis for stored keys.

Check properties that can actually be verified.

Examples:

STORAGE
- Is the key encrypted?
- Is it stored in the approved secure storage?

SOURCE EXPOSURE
- Is the key detected in project files?
- Is the key detected in configuration files?
- Is the key detected in Git-tracked files?

LIFECYCLE
- Does the key have an expiry date?
- Is it expired?
- Is it approaching expiration?

PERMISSIONS
- If scope/permission information is provided, display it.
- Flag overly broad scopes only when there is a clearly defined rule or provider information.

Do NOT claim that simply inspecting the characters of an API key proves whether the key is secure.

==================================================
9. PROJECT SECRET SCANNER
==================================================

Add a scanner that checks the user's project for possible exposed credentials.

It should look for supported secret/key patterns.

When a potential secret is found, show:

Potential Secret Exposure

File:
src/config.ts

Line:
14

Value:
sk-••••••••••••

Severity:
HIGH

Recommendation:
Move the secret to secure storage/environment configuration.

Never display the complete detected secret.

Use only fake secrets during testing.

==================================================
10. EXPIRY MONITORING
==================================================

Implement automatic expiry-status calculation.

Statuses:

ACTIVE
EXPIRING SOON
EXPIRED
NO EXPIRY

Make the warning threshold configurable.

For example:

30+ days:
ACTIVE

1–30 days:
EXPIRING SOON

0 or negative:
EXPIRED

The status must be calculated from the actual expiry date.

Do not hard-code example dates into the application.

==================================================
11. VS CODE NOTIFICATIONS
==================================================

Add VS Code notifications.

Examples:

"GitHub Production API key expires in 7 days."

"Stripe Development API key has expired."

Do NOT place the complete API key in a notification.

Where useful, provide actions:

[View Key]
[Update]
[Delete]

Notifications should not repeatedly spam the user.

Implement sensible notification logic.

==================================================
12. DASHBOARD SUMMARY
==================================================

Add a small API Key summary to the existing dashboard.

Example:

API KEYS

Active: 5
Expiring Soon: 2
Expired: 1
No Expiry: 2

These values must come from the actual database.

Do NOT hard-code them.

==================================================
13. IMPLEMENTATION DOCUMENTATION
==================================================

Create/update:

API_KEY_FEATURE.md

Document:

1. Feature overview
2. Architecture
3. Authentication flow
4. Encryption flow
5. Database schema
6. API endpoints
7. UI components
8. Expiry-monitoring logic
9. Secret-scanning logic
10. Notification logic
11. Security considerations
12. Limitations
13. Testing procedure

Also create/update:

IMPLEMENTATION_GUIDE.md

For every NEW file created for this feature explain:

- File path
- Purpose
- Main functions/classes
- Inputs
- Outputs
- Dependencies
- How it communicates with other files
- Beginner-friendly explanation

==================================================
14. TESTING
==================================================

Create tests specifically for this feature.

Test:

1. User authentication
2. Password hashing
3. Adding an API key
4. Encryption before storage
5. Confirming plaintext is not stored
6. Retrieving a key
7. Authentication before retrieval
8. Editing metadata
9. Deleting a key
10. Multiple API keys
11. Expiry calculation
12. Expiring-soon detection
13. Expired-key detection
14. Secret scanning
15. Secret masking
16. Notification logic
17. Unauthorized vault access

Use fake API keys only.

==================================================
15. SECURITY TEST
==================================================

Create an explicit demonstration proving that API keys are not stored as plaintext.

For example:

Input:
FAKE_TEST_API_KEY_12345

Database:
Encrypted value

Dashboard:
••••••••••••

Retrieved only after authenticated action.

Document this test.

==================================================
16. USER WORKFLOW
==================================================

The final workflow should be:

Sign in
   ↓
Open API Keys
   ↓
Add API Key
   ↓
Encrypt
   ↓
Store securely
   ↓
View masked key
   ↓
Security analysis
   ↓
Expiry monitoring
   ↓
Notification
   ↓
Authenticated retrieval/rotation/deletion

==================================================
17. FILE ORGANIZATION
==================================================

Keep this feature modular.

Prefer a structure similar to:

backend/
└── app/
    ├── auth/
    ├── crypto/
    ├── api_keys/
    ├── models/
    └── database/

extension/
└── src/
    └── apiKeys/

dashboard/
└── src/
    └── components/
        └── apiKeys/

tests/
└── api_keys/

You may adapt this structure to the existing repository rather than creating duplicate infrastructure.

==================================================
18. DO NOT DO THESE THINGS
==================================================

Do NOT:

- Store plaintext API keys
- Store plaintext passwords
- Hard-code real API credentials
- Put secrets in Git
- Log secrets
- Display full keys by default
- Create custom cryptography
- Make an external paid API mandatory
- Add unnecessary cloud infrastructure
- Add unnecessary AI functionality
- Modify unrelated existing project modules
- Create fake security results
- Claim complete API security auditing

==================================================
19. IMPLEMENTATION ORDER
==================================================

Implement ONLY this feature in the following order:

STEP 1:
Inspect existing project architecture.

STEP 2:
Identify where the API Key Management module should integrate.

STEP 3:
Create/update database schema.

STEP 4:
Implement authentication.

STEP 5:
Implement encryption.

STEP 6:
Implement secure API key storage.

STEP 7:
Implement API key CRUD operations.

STEP 8:
Implement authenticated retrieval.

STEP 9:
Implement expiry calculation.

STEP 10:
Implement expiry notifications.

STEP 11:
Implement project secret scanning.

STEP 12:
Implement API Key Vault UI.

STEP 13:
Add dashboard summary.

STEP 14:
Write automated tests.

STEP 15:
Perform security testing.

STEP 16:
Update documentation.

After every step:

- Run tests
- Fix errors
- Explain what changed
- List files created/modified
- Update API_KEY_FEATURE.md
- Update IMPLEMENTATION_GUIDE.md
- Tell me how to test the feature manually

==================================================
20. FINAL ACCEPTANCE CRITERIA
==================================================

Consider the feature complete only when:

✓ User can authenticate
✓ User can add multiple API keys
✓ Keys are encrypted before storage
✓ Plaintext keys are not stored in the database
✓ Keys are masked in the UI
✓ Authenticated retrieval works
✓ Keys can be edited/deleted
✓ Expiry dates are tracked
✓ Expiring keys are detected
✓ Expired keys are detected
✓ VS Code notifications work
✓ Project secret scanning works
✓ Findings mask sensitive values
✓ Automated tests pass
✓ Documentation explains the complete feature
✓ No real credentials are present

IMPORTANT:
Do not rewrite the existing API-Sentinel project.

Add ONLY this API Key Vault and Lifecycle Monitoring feature and integrate it cleanly with the existing project.