# Acceptable Use Policy

QSafe builds an inventory of the cryptography your systems use so that you can
plan a move to quantum-safe algorithms. This policy says how it may be used. It
applies to anyone who runs QSafe, builds on it, or contributes to it.

## 1. Authorised use only

* Scan only systems you **own**, or systems you are **permitted to assess** by
  their owner.
* Get that permission **in writing** before you scan anything you do not own.
  The permission should name the systems, networks or address ranges, the time
  window, and who is responsible on both sides. Keep a copy.
* Stay within the scope you were given. If you are unsure whether a system is
  in scope, do not scan it.
* QSafe's network scanning (testssl.sh, Zeek log import) is off by default.
  Turning it on means you confirm, at a prompt or with `--i-am-authorised`,
  that you are authorised for every listed target. Each confirmation is
  recorded in a local audit log. Do not confirm for targets you are not
  authorised to assess.

## 2. Discovery and reporting only

QSafe is for finding and reporting cryptographic configuration. Do not use it,
or modify it, to:

* exploit any weakness it reports;
* brute-force, guess or crack passwords, keys or other credentials;
* read, copy or extract private keys, keystore contents or other secrets;
* disrupt a service, including denial-of-service or load testing;
* hide your activity or evade monitoring.

## 3. Respect the law

You are responsible for complying with the laws that apply to you and to the
systems you assess. In Malaysia this includes, among others, the Computer Crimes
Act 1997, which makes unauthorised access to computer material an offence.
Other countries have similar laws, and contracts or workplace policies may add
further limits.

This section is general guidance, **not legal advice**. If you are unsure
whether a scan is lawful or permitted, ask the system owner and get advice from
a qualified lawyer before you start.

## 4. Reports are sensitive

QSafe output (scan jobs, CBOMs, dashboard data, audit logs) maps an
organisation's cryptographic weaknesses.

* Keep it on systems you control. QSafe stores output locally by default and
  sends nothing to the QSafe project or anyone else.
* Share it only with people who need it, and only as the system owner allows.
* Do not publish real reports, or attach them to public issues.
* Delete it when it is no longer needed.

QSafe is a self-assessment aid. It is unofficial and is not a NACSA form,
submission or certification. Verify its output before relying on it or
submitting anything to NACSA or any other authority.

## 5. Enforcement

Misuse of QSafe may break the law and this policy. Contributions that add
attack features will not be accepted (see [CONTRIBUTING.md](CONTRIBUTING.md)).
Report misuse of the project's spaces under the
[Code of Conduct](CODE_OF_CONDUCT.md), and vulnerabilities as described in
[SECURITY.md](SECURITY.md).
