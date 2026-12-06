# Changelog

## 1.2.4 - 2026-12-06

- "Send a new code" on the sign-in code step counts down the wait before
  another code can be sent ("Send a new code in 0:45") and cannot be clicked
  until then. Once the sign-in has sent all 3 emails it gives way to a note
  saying so.
- `loginverify/status` also returns `resend_cooldown` and `sends_left`.
- Installing on FOSSBilling 0.8.9 or older stops with "Login verification
  needs a FOSSBilling release newer than 0.8.9" instead of a fatal error.
  Those versions ignore the manifest's `requires`.

## 1.2.3 - 2026-12-06

- The bypass duration dropdown is wide enough for its text ("Valid for 24 hours"
  was cut off).
- The activity table names events in words; the event's code name shows on
  hover.
- The "Other country" badge and the client's country stay on one line.

## 1.2.2 - 2026-12-06

- "Codes sent but never entered" shows 20 clients a page with Previous and
  Next, and has a search box that finds a client by ID, email address or
  name. It used to list every client at once.
- New admin API call `loginverify/unverified_list` returns one page with its
  total and page count. `unverified` and `unverified_total` take optional
  `page` and `search` parameters.

## 1.2.1 - 2026-12-06

- "Codes sent but never entered" leaves out a code the client followed with a
  sign-in from the same IP address, marks codes requested from outside the
  client's own country, shows how many clients it has (and says when it is
  cut off at 200), and links each row to the client's remembered browsers and
  to the bypass form.
- The bypass list's "Used" and "Ended unused" labels are readable: the grey
  badge used to hide its own word.

## 1.2.0 - 2026-12-06

- Works on every database FOSSBilling supports: PostgreSQL and SQLite as well
  as MySQL and MariaDB. The tables are now described with Doctrine's schema
  tools instead of MySQL-only SQL. Existing tables are left as they are.
- The settings page opens on a fresh install, before the settings were first
  saved. It used to fail with a server error.
- Looking up a client ID that does not exist says so instead of failing with
  a server error.

## 1.1.1 - 2026-12-06

- The settings page says the module is not active, with a link to the
  Extensions page, when it is opened while the module is switched off. It
  used to fail with a server error.

## 1.1.0 - 2026-12-04

- The module's emails can go out from their own sender address and name, set
  on the settings page (for example a noreply address). Left empty, they use
  the sender from the email settings.
- The sign-in-without-code bypass has its own form at the top of the settings
  page: the client by ID or email address, valid for 1 hour to 7 days.
- The bypasses of the last 30 days are listed with who granted them and whether
  each is waiting, used or ended. A waiting bypass can be cancelled.

## 1.0.0 - 2026-11-26

First public release, ported to FOSSBilling's typed events, widget slots and
`manifest_version: 1` format.

- Sign-in code for browsers that are not remembered (Off, Monitor and Enforce
  modes).
- Email changes confirmed with a code sent to the new address, with an undo link
  for the old address.
- Backup email address for sign-in codes, required when the main address is at
  a domain hosted on the installation.
- Staff tools: activity, unverified codes, remembered browsers, one-time bypass
  and signing all clients out.
- Codes and undo links are kept out of the email queue, the email history and
  BCC copies.
