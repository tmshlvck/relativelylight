# Upgrading from 0.6 to 0.7

Not released yet: the steps below are for what is on `main`. [CHANGELOG.md](../CHANGELOG.md) has the
full list of changes. Upgrading from an older release, go through
[MIGRATION-0.6.md](MIGRATION-0.6.md) first.

## 1. Turning 2FA off or replacing it takes the second factor

With 2FA on, `POST /profile/totp/disable` and a re-enrolment at `POST /profile/totp` no longer accept
the password ([AUTH.md §5h](AUTH.md#5h-re-authentication-before-sensitive-changes)). They take a code
from the authenticator app, a passkey, or a recovery code. The library's pages already offer just
these. No code changes in the crate's API.

**What can break:**

- **A script or test that turns a user's 2FA off by posting `current_password`** now gets `403`.
  Post a `totp_code`, or a `recovery_code`: the `recovery_code` form field is new on both routes.
- **Support instructions** that tell a user who lost their phone to "sign in with a recovery code,
  then re-enrol with your password". They now use a second recovery code to re-enrol, or to turn
  2FA off. A user with no codes left still needs a manager (`POST /profile/{id}/totp/disable`,
  confirmed with the manager's own factor as before).
