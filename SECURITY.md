# Security policy

## Report

- Private only: Security tab -> Report a vulnerability. No public issue.
- Include: file / module, release or commit, steps to reproduce, impact.

## Response

- Answer: within 14 days.
- Fix: next point release, or a reason why not.
- Disclosure: after the fix, or 90 days.
- Credit in the release notes, if wanted.

## Supported

- Latest release and `main`. No backports.

## Scope

- In: install.sh and what it installs; a service doing more than its unit allows; a
  file a less trusted user can write that a more trusted part reads; input that crashes,
  hangs, hides or forges an alert, or reaches the terminal as escape sequences; an
  event a normal user can hide from sectop.
- Out: upstream software (report upstream); documented limits; attacks that need root
  first.

## Verify

- Release tags are signed from v0.2.1 on: README, Verify a release.
