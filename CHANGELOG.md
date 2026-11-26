# Changelog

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
