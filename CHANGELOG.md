## RHEL10 STIG v1.3.0 - 2026 November - Not-applicable, file-path and pattern fixes

- **RHEL-10-300080 failed every host without bind.** The check text makes the control not
  applicable when the `bind` package is absent, but the test ran `rpm -q bind && grep ...` and
  required exit 0. It now reports `bind-not-installed` and passes when bind is absent, and still
  fails when bind is installed and `/etc/named.conf` lacks the crypto-policies include
- **RHEL-10-800230 and RHEL-10-800240 tested IPv6 settings with IPv6 disabled.** The check text
  makes both not applicable then, and the remediation role skips them when
  `rhel10stig_system_uses_ipv6` is false. Both now sit behind that variable, as RHEL-10-800250 to
  RHEL-10-800280 already did
- **RHEL-10-600520 failed whenever `/etc/sudoers.d` was empty.** The test globbed
  `/etc/sudoers.d/*`, which stays literal when the directory has no files, so `grep` exited 2. It
  now searches the directory
- **RHEL-10-500035 read the wrong file.** It looked for `-f 2` in the stock
  `/etc/audit/rules.d/audit.rules`, which ships `-f 1` and is not where a remediation writes. The
  check text reads `/etc/audit/audit.rules`, the file `augenrules` generates, and so does the test now
- **RHEL-10-600710 could not pass.** It required `grep "^password.*pam_unix.so.*sha512"` to exit 0
  and, in the same test, its output not to contain `sha512`. The output pattern is now positive, so
  a `pam_unix.so` password line with `sha512` passes and one with `yescrypt` fails
- **RHEL-10-700680 could not find a `shosts.equiv` file.** It searched `-name "*.shosts.equiv"`,
  which cannot match a file named `shosts.equiv`, so the test passed with the file present. It now
  runs the check text's `find / -name shosts.equiv`
- **RHEL-10-300010 and RHEL-10-300090 now test what the check text says.** 300010 matched
  `update-crypto-policies --show` against `/^FIPS/`, so a subpolicy such as `FIPS:OSPP` passed; it
  now requires exactly `FIPS` and adds the check text's `hash` and `min_rsa_size` checks. 300090
  ran `update-crypto-policies --check && echo PASS` and passed on `PASS` alone; it now requires the
  check text's message and every file in `/etc/crypto-policies/back-ends/` to link to its namesake
  under `/usr/share/crypto-policies/FIPS/`. The check text's listing names `javasystem.config` and
  `openssl.config`, which Rocky Linux 10.2 does not create, so each back-end present is checked
  rather than that list. `nss.config` may be a regular file, as in the check text example, or a
  link to the FIPS `nss.txt`, which is what `update-crypto-policies --set FIPS` writes there
- **RHEL-10-001050 passed `gpgcheck=2` and failed a host with one repository file.** It counted
  `gpgcheck` lines set to `0`, `false` or `no`, and expected `grep -c` to print a file name, which
  it does not when there is one file. It now lists each `gpgcheck` key whose value is not `1`,
  `true` or `yes`, the values the check text accepts
- **Two tests never ran.** RHEL-10-600450 opened with `exec:` and RHEL-10-701170 with `command::`,
  so the audit binary found no test in either file. Both now open with `command:`. RHEL-10-701170
  also misspelled its `exec` key and expected a file name prefix and single spaces; it now requires
  `* hard core 0` however the columns are spaced, fails any `hard` or `-` core limit above 0, and
  reports not applicable when `kernel.core_pattern` is `|/bin/false`, as the check text allows
  when RHEL-10-701090 disables kernel dumps
- **RHEL-10-600730 passed every host.** The `exec` was in double quotes, so the shell expanded
  `$6` to an empty string and `grep -v ":$6$"` removed every line that ended in a colon, as a standard
  shadow entry does. An MD5 or SHA-256 hash passed. The test now reads the first two fields,
  skips `!` and `*` hashes as the check text does, and matches `:$6$` as a fixed string (#25)
- **RHEL-10-600750 passed with `crypt_style` missing or commented out.** The `exec` printed
  `libuser-not-installed` whenever the `grep` found nothing, not only when libuser was absent. The
  test passed that output as not applicable. It now prints `crypt_style-not-set` when libuser is
  installed and no `crypt_style` line exists, and the test fails on that output (#26)
- **RHEL-10-400335 tested the wrong files.** It looked for group- or world-writable dotfiles under
  `/home`, but the control covers the `systemd-tmpfiles` overrides for the root initialization
  files. A host with no override, or with one at `644`, passed. The test now reads
  `/etc/tmpfiles.d/*.conf` and fails if no active `/usr/share/rootfiles/` line exists, or if any
  such line sets a mode other than `600` (#27)
- **RHEL-10-700720 errored on every host.** Its negative pattern used a `(?!` lookahead, which
  the Go regular expression engine does not support. With `rhel10stig_gui` enabled, the test
  failed whatever `/etc/gdm/custom.conf` held. Both patterns are now anchored and written without
  lookahead, so `AutomaticLoginEnable=false` passes and any other value, or no line, fails (#28)
- **RHEL-10-701230 failed every host.** Its `exec` passed the `(?i)` flag to `grep -E`, which
  has no inline flags, so the command matched nothing and a compliant host failed. The test now
  lists every active `certificate_verification` line in `sssd.conf` and `conf.d/*.conf`. It passes
  when at least one line exists and every line is `ocsp_dgst=sha512` (#29)
- **The audit binary is now syver, minimum 0.16.0.** Syver is the signed, regularly updated
  continuation of the krameff goss fork and reads this content unchanged. `run_audit.sh` defaults
  `AUDIT_BIN` to `/usr/local/bin/syver` and requires 0.16.0, so goss 0.4.8 or 0.5.0 now fails the
  version check. A full run gives the same result for every test under syver 0.16.0 as under goss
  0.4.8. The README requirement and links name syver
- **`run_audit.sh` reported no hostname on a host without the `hostname` command.** It read the
  name with `hostname`, which minimal images such as UBI do not ship, so the run printed
  `hostname: command not found` and `host_hostname` in the Benchmark MetaData block was `null`. It
  now reads `uname -n`, which coreutils provides on every host and returns the same name. Test
  results are unchanged
- **RHEL-10-600110 failed compliant hosts.** It matched each interactive user with
  `grep $name /etc/shadow`, which also matches longer names, so a compliant user `ad` failed on the
  system account `adm`. It now compares the account name exactly with `awk` and fails any
  interactive account over 180 days or with no limit set
- **RHEL-10-200642 failed on every host that forwards its logs.** The test grepped only for `@@`
  and required the server and port inside literal brackets, `@@[10.10.10.10]:[9999]`, which is the
  placeholder in DISA's fix text rather than a configuration rsyslog accepts, so a real legacy line
  failed and a RainerScript `omfwd` action was never looked at. It now follows the check text: it
  passes when an uncommented legacy `@@` line or a `type="omfwd"` action is present in
  `/etc/rsyslog.conf` or `/etc/rsyslog.d/`. Under syver 0.16.0 on Rocky 10, the old test failed
  all seven forwarding fixtures; the new one passes them and fails the five without TCP forwarding
  (none, commented legacy line, commented action, UDP only, `@@` only in a comment)

- **The GPG check tests read only unindented lines and missed repositories with no `gpgcheck`.**
  RHEL-10-001030 and RHEL-10-001040 matched `gpgcheck` and `localpkg_gpgcheck` only at the start of
  a line, so an indented `gpgcheck=0` above an enabled line passed. RHEL-10-001050 looked only at
  lines that set `gpgcheck`, so a repository section with no `gpgcheck` line, or only a commented
  one, passed, where the check text calls a missing option a finding. The tests now read every
  active line at any indentation, accept `1`, `true` or `yes` in any case, fail on any other value,
  and fail a repository section that does not set `gpgcheck`. Under syver 0.16.0 on Rocky 9 the new
  tests were right on all 12 fixtures; the old ones were wrong on three

- **The audit rule tests for privileged commands failed on RHEL 10 whichever rule form was loaded.** The 29 tests from
  RHEL-10-500320 to RHEL-10-500650 required `-F arch=b32` or `-F arch=b64` in the rules file, and
  their `auditctl -l` check required `-S execve`, which RHEL 10 prints as `-S execve,execveat`. The
  fix text gives one rule without `-F arch`, which `auditctl -l` prints with `-S all`. Both
  checks now accept either form. RHEL-10-500690 required `-F dir=/etc/sudoers.d/` in the
  `auditctl -l` output and now also accepts `-F path=/etc/sudoers.d`, the fix text form. Under
  syver 0.16.0 on a hardened Rocky 10.3 host all 30 failed before and pass now. Matched against
  that host's rules and `auditctl -l` output, each new pattern also passes the older `-F arch` form
  and fails once its own rule is removed

- **RHEL-10-600270 could never fail.** Its awk program closed its own quotes, so awk exited with a
  syntax error and empty output, which the test read as a pass. It now lists root and the accounts
  at or above `UID_MIN` with a minimum password age below 1, and fails if awk itself fails. Under
  syver 0.16.0 on Rocky 10 the new test was right on all 8 fixtures; the old one was wrong on 4
  (#40)

- **RHEL-10-400235 missed initialization files that other users can read.** It looked only for
  group or other write and execute, so a 0644 or setuid dotfile passed. It now finds any bit beyond
  0740 in files directly under each home directory, as the check text does. Under syver 0.16.0 on
  Rocky 10 the new test was right on all 9 fixtures; the old one was wrong on 4 (#41)

- **RHEL-10-600700 tested the wrong PAM file and too few rounds.** It read `password-auth`, which
  RHEL-10-600720 covers, and accepted 1000 rounds. It now requires `rounds=` of 100000 or more on
  the `pam_unix.so` password line of `system-auth`, under its own resource name. Under syver 0.16.0
  on Rocky 10 the new test was right on all 6 fixtures; the old one was wrong on 5 (#42)

- **RHEL-10-700860 checked FireWire instead of Bluetooth.** It now requires `install bluetooth
  /bin/false` (or `/bin/true`) and `blacklist bluetooth` on active lines in `/etc/modprobe.conf` or
  `/etc/modprobe.d/`. Under syver 0.16.0 on Rocky 10 the new test was right on all 6 fixtures; the
  old one was wrong on 2 (#43)

- **RHEL-10-700990 could never fail.** It removed every kernel line containing `vsyscall=none` and
  then asserted that none remained. It now counts the kernels `grubby` lists and fails if any lacks
  `vsyscall=none`, if there are none, or if `GRUB_CMDLINE_LINUX` does not set it. Under syver
  0.16.0 on Rocky 10 the new test was right on all 6 fixtures; the old one was wrong on 4 (#44)

- **RHEL-10-700200 reported mounts that had `nodev`.** It now lists nonroot partitions without
  `nodev` and fails on any. Under syver 0.16.0 on Rocky 10 the new test was right on all 4
  fixtures; the old one was wrong on 3 (#45)

- **RHEL-10-700610 passed with `PermitEmptyPasswords` set nowhere.** It read only `sshd -T`, where
  `no` is the OpenSSH default, and its resource was named after `login.defs`. It now requires
  `sshd -T` to report `no` and an active `PermitEmptyPasswords no` line in `sshd_config` or a
  drop-in. Under syver 0.16.0 on Rocky 10 the new test was right on all 6 fixtures; the old one was
  wrong on 2 (#46)

- **The password quality tests failed a compliant layout and stricter values, and RHEL-10-600250
  tested the wrong setting.** RHEL-10-600405 and RHEL-10-600485 accepted only grep exit 0 or 1,
  so they failed whenever `/etc/security/pwquality.conf.d` held no `.conf` file and grep exited 2;
  they now also accept 2, as the other ten do. RHEL-10-600250 checked `dcredit`, which
  RHEL-10-600310 covers, instead of `ucredit`, and the two tests' resource names were swapped.
  The credit tests accepted only `-1`, `minlen` only 15, 16 or 20 to 39, and `difok` only 8 to 39,
  and the `difok` "must not" pattern matched the first digit of 12, so a stricter value failed;
  they now accept any stricter value. The "must not" patterns for `maxrepeat`, `maxclassrepeat` and
  `retry` now catch two-digit values, and the `maxrepeat` one, which never matched grep's
  file-name prefix, now does. Under syver 0.16.0 on Rocky 10, across five layouts (every setting
  in `pwquality.conf` with an empty `pwquality.conf.d`, stricter values, a weaker main-file value
  over a compliant `pwquality.conf.d` file, two-digit weak values, no `ucredit`), the new tests
  gave the expected result each time; the old ones failed RHEL-10-600405 and RHEL-10-600485 on the
  compliant layout, failed four controls on stricter values, and passed with no `ucredit`

- **Five tests could not tell a compliant host from a non-compliant one.** RHEL-10-200643 put
  spaces around each `|` in its grep, so `module(load="imudp")` and `input(...)` lines never
  matched, and its "must not" pattern ran on `file:line` output, so it passed with listeners
  active; it now lists uncommented lines holding any of the check text's six keywords and expects
  none. RHEL-10-400310 failed any host with an active `umask` line, `umask 077` included; it now
  fails only a value whose group and other digits are not both 7. RHEL-10-701190 ran only the
  `/proc/cpuinfo` half of the check; it now also runs the check text's `grubby --info=ALL`
  command and fails on `noexec`. RHEL-10-701220 and RHEL-10-701290 used `grep -E '^(?i)...'`,
  which GNU grep rejects, so they never passed; they now run the check text's `grep -irs` and
  match the value on each line. Under syver 0.16.0, in Rocky 10 containers and on a Rocky 10.3
  host with each state planted, the new tests passed the compliant states and failed the
  non-compliant ones; the old ones passed an active `imudp` listener and a `noexec` kernel
  argument, and failed `pam_cert_auth = True`, `offline_credentials_expiration = 1` and
  `umask 077`

- **RHEL-10-300070 failed every host without libreswan, and missed an include in `/etc/ipsec.d`.** The
  check text makes the control not applicable when the IPsec service is not installed, and greps
  both `/etc/ipsec.conf` and `/etc/ipsec.d/*.conf`. The test required `/etc/ipsec.conf` to exist
  and read only that file. It now passes when libreswan is not installed or when either location
  includes `/etc/crypto-policies/back-ends/libreswan.config`, and still fails when libreswan is
  installed without the include

## RHEL10 STIG v1.3.0 - 2026 October - V1R2 -> V1R3 benchmark alignment

Aligned to DISA RHEL 10 STIG Version 1, Release 3 (30 September 2026). Two rules added, one
removed, 435 controls in total, and no severity changed, so nothing moved between `cat_` directories.

- **RHEL-10-300085 is new and had no test.** The benchmark now requires
  `/etc/pki/tls/openssl.cnf` to carry `.include = /etc/crypto-policies/back-ends/opensslcnf.config`,
  which is what makes the systemwide crypto policy reach OpenSSL at all. Added as a CAT I `file:`
  test with its own toggle; without the include, every other crypto-policy control can pass while
  OpenSSL quietly ignores the policy
- **RHEL-10-500605 is new and had no test.** Added the paired `audit_conf_useradd` and
  `audit_running_useradd` checks for the `privileged-useradd` rule, following the shape already used
  for the neighbouring privileged-command controls
- **RHEL-10-200050 was withdrawn as a duplicate.** Its test file and toggle are removed.
  `rhel10stig_tftp_server_required` stays: RHEL-10-800310 still consumes it for secure-mode
  enforcement, and dropping it would break that control
- **132 Rule_ID values carried the previous release revision.** Only the `r<revision>` suffix moved;
  the `SV-` and `V-` numbers are unchanged. 144 occurrences across 132 files, because a control with
  two tests carries two `meta:` blocks and both had to move
- **17 titles did not match the V1R3 wording**, across 14 files. Includes the benchmark-wide
  `DOD` to `DoW` rename, RHEL-10-600000 retitled to the single-user and maintenance modes wording,
  and RHEL-10-700920 restated from 15 minutes to 10
- **RHEL-10-600100 and RHEL-10-600110 still enforced the 60-day maximum password lifetime.** The
  benchmark raised it to 180 days. The first capped `PASS_MAX_DAYS` at 60 by regex, the second
  compared `$5 > 60` against `/etc/shadow`, so both reported a finding on a host configured exactly
  as V1R3 requires
- **RHEL-10-500450 and RHEL-10-500490 required an `auid` filter the benchmark removed.** The rules
  now monitor all users, so a correctly configured host failed both tests
- **RHEL-10-500680 asserted the wrong audit key.** The benchmark changed the `/etc/sudoers` rule key
  to `identity`; the test still grepped for and asserted `logins`
- **RHEL-10-500690 pinned the sudoers.d watch to `-F dir=` with a trailing slash.** The benchmark
  now shows `-F path=/etc/sudoers.d`. Since auditd renders a directory watch as `dir=` whichever
  form is written, the test accepts either spelling with an optional trailing slash, and pins the
  key to `identity`
- **RHEL-10-600750 failed on any host without libuser.** The benchmark adds a not-applicable note
  for that case. The test was a `file:` resource asserting on `/etc/libuser.conf`, so a missing
  package produced a finding rather than an exemption; it is now a command that reports the
  package-absent case explicitly
- **RHEL-10-600000 pinned the GRUB password hash to 10000 iterations.** The benchmark asks only that
  the hash begin `grub.pbkdf2.sha512`, so a host hashed at any other iteration count failed
- **RHEL-10-001030, RHEL-10-001040, RHEL-10-001050 and RHEL-10-200000 accepted only `1` or `True`.**
  The benchmark now allows `1`, `true` or `yes`, and the repository check additionally missed
  `gpgcheck=false` and `gpgcheck=no`, which are findings it was silently passing
- **RHEL-10-200648 asserted the superseded cron logging shape.** The benchmark rewrote the control
  around a dedicated `cron.*` rule writing to `/var/log/cron` and dropped the
  `cron.none /var/log/messages` requirement. The test accepts both the modern `action(type="omfile")`
  form and the legacy form
- **RHEL-10-701270 asserted a Subject line that could never match.** The pattern was `^\*Subject:`
  where the adjacent Issuer pattern is `^\s*Issuer:`; `\*` matches a literal asterisk, which
  `openssl x509 -text` never emits. Corrected to `^\s*Subject:`
- **The certificate distinguished name in RHEL-10-701270 is deliberately not renamed.** V1R3 rewrote
  `OU = DoD` to `OU = DoW` in its sample output while leaving `CN = DoD Root CA 3` in the same
  distinguished name. A name is a property of the issued certificate, not of the benchmark, and
  matching `DoW` would fail against the certificate the benchmark itself names
- benchmark version string moved to `v1.3.0` in the three places that define or state it:
  `vars/STIG.yml`, `run_audit.sh` (`BENCHMARK_VER`) and `README.md`. The paired remediation role
  resolves this branch through `audit_git_version: "benchmark_{{ benchmark_version }}"`, so the two
  must move together

## RHEL10 STIG v1.2.0 - 2026 October - Benchmark version string moved to the dotted form

- the benchmark version string changes from `v1r2` to `v1.2.0`, and this content is published on a
  new `benchmark_v1.2.0` branch. `benchmark_v1r2` is left in place and unchanged, so any remediation
  role still pointing at the old string keeps resolving; nothing is cut over by this alone
- updated in the three places that define or state it: `vars/STIG.yml`, `run_audit.sh`
  (`BENCHMARK_VER`) and `README.md`. `goss.yml` and the `audit_json_vars` line in `run_audit.sh`
  consume the value rather than defining it, so they follow automatically
- **RHEL-10-600010 tested an unrelated control.** Its title is the grub superusers requirement, but
  the exec ran `awk -F: '$4 < 1' /etc/shadow`, a minimum-password-age check that never reads grub.
  Any host with no zero-min-age account passed it unconditionally. It now uses a `file:` resource
  against `/etc/grub2.cfg` asserting `set superusers="<name>"`, matching the benchmark check text
  and the sibling RHEL-10-600000 test
- **`rhel10stig_grub_superuser` defaulted to `root`.** The benchmark requires a unique superuser
  name and the paired remediation's own comment says it "must not be a common name such as root".
  Run standalone the audit therefore asserted the forbidden value; run through the role the bridge
  template overrode it, so the defect only showed outside the role. Now `stig_boot_user`, matching
  the remediation default
- **RHEL-10-800310 asserted against the vendor unit.** It grepped `ExecStart` in
  `/usr/lib/systemd/system/tftp.service`, which remediation never modifies - the secure-mode setting
  is written to a drop-in at `/etc/systemd/system/tftp.service.d/secure.conf`. The test failed
  permanently after remediation. It now reads `systemctl cat tftp.service`, which renders the merged
  unit including drop-ins
- RHEL-10-800310 was also the only one of the 434 test files missing the blank line after `---`;
  restored, so the set is uniform
- the dotted form matches the convention the Ubuntu audit content already uses, where a `vXrY`
  remediation pairs with a `vX.Y.0` audit branch. The paired remediation role resolves this branch
  through `audit_git_version: "benchmark_{{ benchmark_version }}"`, so the two must move together
- **38 test titles did not match the benchmark.** Titles are the text an assessor reads in the report,
  and they had drifted in three ways. Five said `for tmp.` or `for var/log.` where the benchmark says
  `/tmp` and `/var/log`, the leading slash having been lost when the benchmark's quotation marks were
  stripped. Four carried escaped `\"` quotes, which no other audit role in the fleet does. The rest
  were stale wording the benchmark has since changed, including RHEL-10-500780 and RHEL-10-500810,
  whose titles still listed the old syscall sets although both the tests and the paired remediation
  template already cover `fchmodat2` and `renameat2`. The clearest was RHEL-10-400250, titled for
  `/etc/passwd` while correctly testing `/etc/group-`. Titles now carry the benchmark text with the
  quotation marks removed, matching the STIG RHEL Fleet convention, and the per-resource
  qualifier suffixes such as `| conf` are preserved. No test logic is touched; all 538 titles now
  agree with V1R2 and the rendered suite still holds 974 tests

- **66 tests reported identifiers from the DISA RHEL 9 STIG.** Each test file carries one or two `meta:` blocks, and in
  66 files the second block had been left behind when the content was first derived:
  it still held that benchmark's `Vul_ID` and `Rule_ID`, and in one case (RHEL-10-700420) a `STIG_ID`
  of `RHEL-09-431010`. The whole RHEL-10-500300 to RHEL-10-500810 run was affected. Because goss
  gates on the `rhel10stig_NNNNNN` toggles rather than on these fields, every test still ran and
  passed correctly, but the JSON report cited identifiers that do not appear in the RHEL 10
  benchmark, so a report could not be reconciled against a checklist. The second block in each file
  now matches the first, which was already correct; this also brings four `Vul_ID`/`Rule_ID` pairs
  that pointed at a neighboring RHEL 10 control into line, corrects two `Cat` values
  (RHEL-10-000510 is CAT I, RHEL-10-700420 is CAT II), and fills in CCI and SRG references the stale
  blocks were missing. Verified by rendering and running the full suite before and after: 974 tests
  and 144 failures either way, with no `exec`, `stdout` or `exit-status` line changed
- **RHEL-10-300010 and RHEL-10-300090 now test what the check text says.** 300010 matched
  `update-crypto-policies --show` against `/^FIPS/`, so a subpolicy such as `FIPS:OSPP` passed; it
  now requires exactly `FIPS` and adds the check text's `hash` and `min_rsa_size` checks. 300090
  ran `update-crypto-policies --check && echo PASS` and passed on `PASS` alone; it now requires the
  check text's message and every file in `/etc/crypto-policies/back-ends/` to link to its namesake
  under `/usr/share/crypto-policies/FIPS/`. The check text's listing names `javasystem.config` and
  `openssl.config`, which Rocky Linux 10.2 does not create, so each back-end present is checked
  rather than that list. `nss.config` may be a regular file, as in the check text example, or a
  link to the FIPS `nss.txt`, which is what `update-crypto-policies --set FIPS` writes there
- **RHEL-10-001050 failed a compliant repository and passed a disabled one.** It counted any line
  matching `gpgcheck.*=0`, so `repo_gpgcheck=0` failed it while `gpgcheck = 0`, `gpgcheck=False`
  and `gpgcheck=2` passed. It now lists each `gpgcheck` key whose value is not `1`, which is what
  the V1R2 check text's `grep -w gpgcheck` reads and requires
- **Two tests never ran.** RHEL-10-600450 opened with `exec:` and RHEL-10-701170 with `command::`,
  so the audit binary found no test in either file. Both now open with `command:`. RHEL-10-701170
  also misspelled its `exec` key and expected a file name prefix and single spaces; it now requires
  `* hard core 0` however the columns are spaced, fails any `hard` or `-` core limit above 0, and
  reports not applicable when `kernel.core_pattern` is `|/bin/false`, as the check text allows
  when RHEL-10-701090 disables kernel dumps

## RHEL10 STIG v1r2 - 2026 August - Company name updated to Quantum Sky

- the parent company name changed from Tyto Athene to Quantum Sky. Renamed in `LICENSE`, the only place this repository carries it
- deliberately not renamed: existing entries in this file, which record what was true when written

## RHEL10 STIG v1r2 - 01 July 2026

- RHEL-10-800060: made the two-name-server check systemd-resolved aware. It counted nameservers in /etc/resolv.conf only, so a host using systemd-resolved (where resolv.conf is the 127.0.0.53 stub and the real servers live in /etc/systemd/resolved.conf) false-failed. The command now counts non-stub nameservers in /etc/resolv.conf and DNS= servers in /etc/systemd/resolved.conf (+ resolved.conf.d/*.conf), passing when either location provides at least two; FallbackDNS is not counted. Also widened the count match to accept 10+ servers
- Updated to DISA RHEL 10 STIG Version 1, Release 2 (434 controls, none added or removed)
- README: pointed the `[Goss]` link at the krameff fork (`github.com/krameff/goss`) instead of the upstream `goss.rocks`, matching the migrated audit binary source and the RHEL10-CIS-Audit sibling; removed the stray parentheses around the `[goss documentation]` reference-link target (they broke the link)
- RHEL-10-701250 / 701260: relaxed the goss checks to verify only that the override drop-in under `/etc/systemd/system/*.service.d/` carries the sulogin `ExecStart`; removed the requirement that the RPM-owned base units `/usr/lib/systemd/system/{emergency,rescue}.service` have their `ExecStart`/`ExecStartPre` commented out (that required modifying vendor files). Matches DISA's check (which accepts the drop-in) and the remediation role's reset-style drop-in
- Bumped the DISA rule revision on the 10 rules revised in V1R2: 200530, 200611, 200691, 500040, 500410, 600730, 600750, 700750, 700920, 701130
- RHEL-10-200530: removed CCI-002314 and CCI-002322
- RHEL-10-700920: removed CCI-000057
- RHEL-10-200611: check the pcscd socket (was the pcscd service) per the V1R2 "specify socket" requirement; title updated
- RHEL-10-700750: idle-delay threshold 900 -> 600 (10 minutes); title updated
- Reconciled three pre-existing goss CCI sets to the XCCDF (500690, 700980, 701050)
- Fixed a mislabeled duplicate sub-check in cat_1/RHEL-10-701050.yml (was tagged RHEL-10-700930 with RHEL 9 SV/V IDs; retagged to 701050 with CCI-003992)
- benchmark_version updated to v1r2 (vars/STIG.yml, run_audit.sh, README)

## July 2026

- Updated links that the audit comes from, goss-org moved to krameff
- Fixed goss version discovery to read only the first line of `goss -v` (krameff builds emit a second banner line)
- Simplified OS discovery to use the BENCHMARK_OS variable

RHEL10 STIG v1r1 - March 2026
# Initial
