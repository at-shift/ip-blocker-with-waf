# Login history adapters — local verification

Date: 2026-11-30 (Asia/Tokyo). This records the initial local feature validation on a working tree based on 1.0.4, before the subsequent 1.1.0 release work. At that validation stage no public or production change was performed. See RELEASE_1.1.0.md for the packaged-release validation.

## Behavior

- Preserve the two existing WAF consent keys. Add independent, initially disabled `cloudsecure_login`, `wordfence_login` and `wordfence_lockout` sources.
- Read CloudSecure failed (`2`) and disabled (`3`) results separately. Disabled can include authentication policy refusals.
- Read Wordfence `wfLogins` only with `fail = 1` and the explicit supported action allowlist: `loginFailValidUsername`, `loginFailInvalidUsername`, `loginFailPasskey`, `loginFailPasskeyRequired`.
- Read Wordfence `wfHits` exact `lockedOut` records separately. These are recorded requests, not a count of distinct lockout decisions. No WAF/login/lockout totals are combined.
- Keep existing rolling thresholds, manual blocking, protected IPs, managed-block badges, backup requirements and SDN measurement behavior. Read no username, password, account ID, URL, payload or User-Agent into this plugin.

## Environment and evidence

The flow under test was: Connections & safety → save a source opt-out → read the disabled source → save opt-in → select each login/lockout source → read separate result groups.

- Disposable WordPress 7.1, PHP 8.6.0, MySQL 8.4.9; site timezone Asia/Tokyo.
- Dedicated test database `ipbw_login_20261130` and dedicated MySQL socket, not an existing client site.
- Synthetic provider tables; no live attack data or real user accounts copied. Provider-presence markers are fixture classes/constants rather than full running provider plugins.
- UI URL `http://127.0.0.1:8097/`, Playwright with installed headless Chrome; desktop 1440 × 1100 and mobile 390 × 844.
- Browser plugin not available in this session; existing local Playwright runtime used. No new browser dependency installed.
- UI evidence files: `output/ipbw-login-20261130/desktop.png` and `mobile.png` under the parent workspace, outside this repository. Synthetic IP values in those images are test inputs, not allegations about those addresses.
- The PHP development server is not Apache. Its expected unsupported-server warning appeared, while log reading continued. No server-block application was attempted in the browser fixture.

| Check | Result |
| --- | --- |
| Page identity / meaningful content | Pass: atshift IP Blocker and Japanese security-record heading |
| Blank page / framework error overlay | Pass: populated table, no overlay |
| Console / page errors | Pass: none |
| Interaction | Pass: saved opt-out prevents reading; saved opt-in enables reading |
| Source separation | Pass: CloudSecure 2 groups; Wordfence login 4 groups; Wordfence lockout 1 group |
| Counts | Pass: 35 synthetic rows per supported result, without successful or unknown results |
| Desktop screenshot | Inspected after navigation animations completed |
| Mobile screenshot | Inspected: stacked table, document width 390 / viewport width 390 |
| Existing regressions | 179 assertions passed |
| New isolated login checks | 94 assertions passed |
| Actual MySQL / WordPress catalog checks | 196 assertions passed |
| Translation catalogs | All 142 entries in all 14 non-English catalogs; format, technical tokens and compiled equality passed |
| PHP syntax / whitespace | Passed |
| Installable packages | Official and legacy GitHub ZIPs built and archive integrity passed |
| Packaged official ZIP | Installed into disposable WordPress; real-SQL checks repeated successfully |
| Plugin Check 2.2.0 | No errors found on the installed official ZIP |

## Commands

```sh
php tests/run.php
php tests/identity.php
php tests/measurement.php
php tests/admin-flow.php
php tests/observations.php
php tests/logins.php
php tests/updater.php
python3 tests/translations.py
find wordpress-plugin tests -name '*.php' -print0 | xargs -0 -n1 php -l
git diff --check
bash bin/build.sh /tmp/ipbw-login-package
bash bin/build-github.sh /tmp/ipbw-login-package
```

On the specifically guarded disposable WordPress database only:

```sh
wp eval-file /path/to/repository/tests/login-wordpress.php
wp plugin check atshift-ip-blocker --format=json
```

Provider schema references: supplied CloudSecure WP Security 1.4.18 `modules/login-log.php`, `modules/common.php` and `modules/disable-login.php`; Wordfence upstream SVN trunk `lib/wfSchema.php`, `lib/wfLog.php`, `lib/wordfenceClass.php` and `lib/wfAuthenticationLog.php` read on the verification date. No third-party provider code is bundled.

## Limits

This verifies adapter SQL and UI with synthetic records, not every provider version or a full provider-generated login sequence. Logging settings, retention, schema changes and authentication mechanisms outside the explicit allowlist can result in missing observations. No Firefox/Safari or real Apache application test was added for this read-only feature; the existing server-file and SDN regression fixtures passed. New translations are assistant-authored and checked, not native-speaker certified. Version bump and publication remain separate work.
