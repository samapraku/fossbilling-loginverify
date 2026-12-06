# Login verification for FOSSBilling

A FOSSBilling module that stops sign-ins made with a stolen password.

When a client signs in from a browser that has not been verified before, the
module holds the sign-in and emails a six-digit code. The client enters the code
on the sign-in page, and can choose to have the browser remembered. A bot that
has a working email/password pair but no access to the client's inbox stops
there.

The module also protects the email address that the codes go to:

- **Email changes need a code sent to the new address.** The profile form can no
  longer change the email address; clients use the module's *Sign-in security*
  page instead.
- **The old address can undo a change.** After a change, the old address gets a
  link that restores it, signs every session out and forgets every remembered
  browser. The link is valid for 7 days.
- **Clients can add a backup address.** Codes go to the backup address too. If a
  client's email is at a domain they host or registered on your installation,
  the dashboard asks them to add a backup address elsewhere, because codes cannot
  reach them while that service is down.

## Requirements

- FOSSBilling **newer than 0.8.9**. The module relies on the typed events,
  widget slots and `manifest_version: 1` format that are on FOSSBilling's `main`
  branch but not in the 0.8.9 release.
- PHP 8.3 or later.
- MySQL, MariaDB, PostgreSQL or SQLite: any database FOSSBilling runs on.

## Installation

Install it from **Extensions** in the admin area. To install by hand, extract
the release ZIP into `src/modules/Loginverify` and activate the module.

The module creates its tables when it is activated. Deactivating it keeps them,
so remembered browsers survive a deactivation.

## Configuration

Open **Settings → Login verification**.

| Setting | What it does |
| --- | --- |
| Mode | **Off**: sign-in works with the password alone. **Monitor**: nobody is asked for a code. Browsers signing in from a country the client used before the cutoff date are remembered, and the other sign-ins are counted as "would challenge". **Enforce**: sign-ins from a browser that is not remembered need the emailed code. |
| Remember browsers for | Days a remembered browser stays trusted (1–365). Each sign-in renews it, so only a browser left unused expires. |
| Known-country cutoff | In Monitor mode, only countries seen in a client's sign-ins before this date (or at signup) count as known. Set it to a date before the first suspicious sign-ins. |
| Send codes from | Sender address and name of all the module's emails, for example a noreply address. Left empty, the sender from the email settings is used. The mail server must be allowed to send for the address (SPF, DKIM), or the codes may land in spam. |

The email change and backup address rules apply in Monitor and Enforce modes.

### Suggested rollout

1. Switch to **Monitor** for a week or two. Clients' usual browsers get
   remembered without being asked for anything, and the activity table shows how
   many sign-ins would have been challenged.
2. Switch to **Enforce**.
3. Click **Sign out all clients**, so that sessions opened with stolen passwords
   before the switch do not stay open.

### Staff tools

The settings page also shows:

- sign-in activity for the last 24 hours and 7 days;
- codes that were sent but never entered. Whoever asked for those had the right
  password, so unless the client explains it, treat the password as stolen;
- a form that lets a client's next sign-in through without a code, for clients
  who have lost access to their inbox. Staff give the client's ID or email
  address and how long it stays usable (1 hour to 7 days). The bypasses of the
  last 30 days are listed with who granted them and whether each is waiting,
  used or ended, and a waiting one can be cancelled;
- per client: remembered browsers (with a button to forget them) and the backup
  address.

Two staff permissions control this: **View login verification** and **Manage
login verification**.

## How it works

- The module listens to `AfterClientLoginEvent`, which FOSSBilling dispatches
  after the password is accepted and before the session is signed in. When the
  browser is not remembered, the listener throws error `2601`, and the sign-in
  waits in the session for the code.
- A widget in the `client.page.login.form.after` slot handles the login form's
  submit. On error `2601` it replaces the form with the code step. The code
  step also opens when a sign-in is already waiting, for example after a reload.
  Its "Send a new code" button counts down the wait between emails, and gives
  way to a note once the sign-in has sent all 3.
- A remembered browser holds a random 64-character cookie. Only its SHA-256 hash
  is stored. Codes are stored as HMACs keyed on the installation salt.
- Code emails are rate-limited: 5 per account per hour, 3 per sign-in, with 60
  seconds between resends. Each code is valid for 10 minutes and allows 5
  attempts.
- Changing or resetting the password forgets all remembered browsers.
- Emails that carry a code or an undo link are sent at once and never queued,
  kept in the email history or copied to the BCC address. They are still
  editable under **Settings → Email templates**. If one fails to send, the
  client asks for a new code. The notice that a backup address was added or
  removed has no secret in it and appears in the history as usual.

## Known limitations

- **Client API keys are not covered.** FOSSBilling has no event for client API
  key logins, so a client's API key still works without a code. If your clients
  don't use API keys, you lose nothing; otherwise, treat a client's API key as a
  password.
- **Only the default login form shows the code step.** Other sign-in forms (for
  example an embedded one) show the error message, and the client finishes on
  the sign-in page, which opens on the code step.

## Development

Tests use Pest and run inside a FOSSBilling checkout:

```bash
git clone https://github.com/FOSSBilling/FOSSBilling.git
cp -r . FOSSBilling/src/modules/Loginverify
cd FOSSBilling
composer install
php -r '$c = require "src/config-sample.php"; file_put_contents("src/config.php", "<?php\nreturn " . var_export($c, true) . ";\n");'
APP_ENV=test src/vendor/bin/pest --test-directory ../tests --configuration phpunit.xml.dist src/modules/Loginverify/tests
APP_ENV=test src/vendor/bin/phpstan analyse --configuration phpstan.neon src/modules/Loginverify
```

CI runs the same steps against FOSSBilling's `main` branch on every push.

## Releasing

Update `version` in `manifest.json` and `CHANGELOG.md`, then push a tag such as
`v1.0.0`. The release workflow checks that the tag matches the manifest, builds
the ZIP (manifest at the root, without tests or CI files) and attaches it to a
GitHub release.

## License

Apache-2.0.
