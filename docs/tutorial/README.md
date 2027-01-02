# Tutorials

[Rakitra WAF documentation](../README.md)

You can control Rakitra WAF in three ways. They show the same data and use the same rules for permissions, so a change made in one is visible in the others at once.

| Interface | What it is | Good for |
|---|---|---|
| [Web panel](web/README.md) | Pages in your browser, in five languages | Starting out, charts, and colleagues who do not use a terminal |
| [TUI](tui/README.md) | A full screen inside your terminal, used with the keyboard | Working over SSH without remembering commands |
| [CLI](cli/README.md) | One command at a time | Scripts, quick checks, and tasks on the server itself |

If you are not sure, take the web panel.

## Where each task is

Every row leads to the same task in all three interfaces.

### Applications

| Task | CLI | TUI | Web panel |
|---|---|---|---|
| Add an application | [`app add`](cli/applications.md#app-add) | [Add](tui/applications.md#add-an-application) | [Add](web/applications.md#add-an-application) |
| See all applications | [`app list`](cli/applications.md#app-list) | [List](tui/applications.md#the-list) | [List](web/applications.md#the-list) |
| Test whether it works | [`app check`](cli/applications.md#app-check) | [Test](tui/applications.md#test-whether-it-works) | [Is it working?](web/applications.md#is-it-working) |
| Switch between detect, block, and off | [`app mode`](cli/applications.md#app-mode) | [Protection](tui/applications.md#change-the-protection) | [Protection](web/applications.md#change-the-protection) |
| Change domains and upstreams | [`app set`](cli/applications.md#app-set) | [Connection](tui/applications.md#connection) | [Connection](web/applications.md#connection) |
| Set up HTTPS | [`app set`](cli/applications.md#app-set) | [HTTPS](tui/applications.md#https) | [HTTPS](web/applications.md#https) |
| Change the block page | [`app set`](cli/applications.md#app-set) | [Block page](tui/applications.md#block-page) | [Block page](web/applications.md#block-page) |
| Copy an application | No command | [Duplicate](tui/applications.md#duplicate-an-application) | [Duplicate](web/applications.md#duplicate-an-application) |
| Delete an application | [`app remove`](cli/applications.md#app-remove) | [Delete](tui/applications.md#delete-an-application) | [Delete](web/applications.md#delete-an-application) |

### Protection

| Task | CLI | TUI | Web panel |
|---|---|---|---|
| Add a rule or virtual patch | [`rule add`](cli/rules.md#rule-add) | [Make a rule](tui/rules.md#make-a-rule) | [Make a rule](web/rules.md#make-a-rule) |
| Test a rule on one request | [`rule test`](cli/rules.md#rule-test) | [Test a rule](tui/rules.md#test-a-rule) | [Try a rule](web/rules.md#try-a-rule-on-one-request) |
| Refuse an IP | [`access add`](cli/ips-and-countries.md#access-add) | [Block an IP](tui/ips-and-countries.md#block-an-ip-address) | [Block an IP](web/ips-and-countries.md#block-an-ip-address) |
| Refuse or allow countries | [`access add`](cli/ips-and-countries.md#access-add) | [Countries](tui/ips-and-countries.md#allow-only-some-countries) | [Countries](web/ips-and-countries.md#block-countries-or-let-in-only-some) |
| Install a location database | [`access geoip`](cli/ips-and-countries.md#access-geoip) | [Install](tui/ips-and-countries.md#install-a-location-database) | [Install](web/ips-and-countries.md#install-a-location-database) |
| Limit requests | [Example](cli/bots-limits-and-gate.md#limit-how-much-one-visitor-can-ask) | [Limit](tui/bots-limits-and-gate.md#limit-how-much-one-visitor-can-ask) | [Limit](web/bots-limits-and-gate.md#limit-how-much-one-visitor-can-ask) |
| Protect a login | [Example](cli/bots-limits-and-gate.md#protect-a-login) | [Login](tui/bots-limits-and-gate.md#protect-a-login) | [Login](web/bots-limits-and-gate.md#protect-a-login) |
| Unlock a visitor who typed too many wrong passwords | [`app unlock`](cli/applications.md#app-unlock) | [Unlock](tui/bots-limits-and-gate.md#unlock-a-visitor) | [Unlock](web/bots-limits-and-gate.md#unlock-a-visitor) |
| Check for a real browser, or show a CAPTCHA | [Example](cli/bots-limits-and-gate.md#check-for-a-real-browser) | [Check](tui/bots-limits-and-gate.md#check-for-a-real-browser) | [Check](web/bots-limits-and-gate.md#check-for-a-real-browser) |
| Hold visitors in a waiting room | [Example](cli/bots-limits-and-gate.md#hold-visitors-in-a-waiting-room) | [Waiting room](tui/bots-limits-and-gate.md#hold-visitors-in-a-waiting-room) | [Waiting room](web/bots-limits-and-gate.md#hold-visitors-in-a-waiting-room) |
| Put a sign-in page in front | [Example](cli/bots-limits-and-gate.md#put-a-password-in-front) | [Gate](tui/bots-limits-and-gate.md#put-a-sign-in-page-in-front) | [Gate](web/bots-limits-and-gate.md#put-a-sign-in-page-in-front) |
| Learn and enforce the shape of an API | [`schema`](cli/api-protection.md) | [API protection](tui/api-protection.md) | [API protection](web/api-protection.md) |
| See which rules are safe to block | [`readiness`](cli/replay-and-readiness.md#readiness) | [Ready to block?](tui/replay-and-readiness.md#ready-to-block) | [Ready to block?](web/replay-and-readiness.md#ready-to-block) |
| Try a change on recorded requests | [`replay`](cli/replay-and-readiness.md#replay) | [Try a change](tui/replay-and-readiness.md#try-a-change) | [Try a change](web/replay-and-readiness.md#try-a-change) |
| Install fixes from a feed | [`feed apply`](cli/rule-packages-and-feeds.md#feed-apply) | [Install a fix](tui/rule-packages-and-feeds.md#install-a-fix) | [Fixes](web/rule-packages-and-feeds.md#fixes-for-known-holes) |

### Activity

| Task | CLI | TUI | Web panel |
|---|---|---|---|
| Find out why a request was blocked | [`events show`](cli/events.md#events-show) | [Open an event](tui/events.md#open-an-event) | [Open an event](web/events.md#open-an-event) |
| Watch requests as they come in | [`events tail`](cli/events.md#events-tail) | [Events](tui/events.md#the-list) | [Events](web/events.md#the-list) |
| Save events to a file | [`events export`](cli/events.md#events-export) | [Export](tui/events.md#export-events) | [Events](web/events.md#the-list) |
| Get a curl command that repeats a request | [`events show`](cli/events.md#events-show) | [Send again](tui/events.md#send-the-request-again) | Not in the panel |
| Read a whole attack | [`incident show`](cli/incidents.md#incident-show) | [Open an incident](tui/incidents.md#open-an-incident) | [Open an incident](web/incidents.md#open-an-incident) |
| Make a report | [`incident report`](cli/incidents.md#incident-report) | [Report](tui/incidents.md#make-a-report) | [Report](web/incidents.md#make-a-report) |
| Look at possible mistakes | [`false-positive list`](cli/false-positives-and-exceptions.md#false-positive-list) | [Check](tui/false-positives-and-exceptions.md#check-what-may-be-a-mistake) | [Blocked by mistake?](web/false-positives-and-exceptions.md#blocked-by-mistake) |
| Let a request through | [`exception add`](cli/false-positives-and-exceptions.md#exception-add) | [Let through](tui/false-positives-and-exceptions.md#let-a-request-through) | [Let through](web/false-positives-and-exceptions.md#let-a-request-through) |
| Make an exception without an event | [`exception add`](cli/false-positives-and-exceptions.md#exception-add) | [Without an event](tui/false-positives-and-exceptions.md#make-an-exception-without-an-event) | Not in the panel |
| See numbers and trends | [`stats`](cli/statistics.md#stats) | [Statistics](tui/statistics.md) | [Statistics](web/statistics.md) |
| Watch each request while it happens | Not in the CLI | Not in the TUI | [Live traffic](web/live-traffic.md) |
| Make a link to the live traffic | [`share`](cli/statistics.md#share) | [Share](tui/statistics.md#share-the-live-traffic) | [Share](web/live-traffic.md#share-it) |
| Ask the AI Advisor | [`advisor`](cli/ai-advisor-and-chat.md) | [Ask](tui/ai-advisor-and-chat.md#ask-about-an-event) | [Ask](web/ai-advisor-and-chat.md#ask-about-an-event) |
| Use the AI chat | [`chat ask`](cli/ai-advisor-and-chat.md#chat-ask) | [AI chat](tui/ai-advisor-and-chat.md#ai-chat) | [AI chat](web/ai-advisor-and-chat.md#ai-chat) |

### Server and settings

| Task | CLI | TUI | Web panel |
|---|---|---|---|
| Create the first admin | [`init`](cli/getting-started.md#init) | Not in the TUI | [First account](web/getting-started.md#create-the-first-account) |
| Connect to another server | [`login`](cli/getting-started.md#login) | [Another server](tui/getting-started.md#go-to-another-server) | [Open the panel](web/getting-started.md#open-the-panel) |
| Invite someone | [`user invite`](cli/users-tokens-and-audit.md#user-invite) | [Invite](tui/users-tokens-and-audit.md#invite-someone) | [Invite](web/users-tokens-and-audit.md#invite-someone) |
| Help someone who lost a password or phone | [`user reset`](cli/users-tokens-and-audit.md#user-reset) | [Reset](tui/users-tokens-and-audit.md#someone-lost-a-password-or-phone) | [Reset](web/users-tokens-and-audit.md#someone-lost-a-password-or-phone) |
| Make a token for a program | [`token add`](cli/users-tokens-and-audit.md#token-add) | [Token](tui/users-tokens-and-audit.md#make-a-token) | [Token](web/users-tokens-and-audit.md#create-a-token) |
| See who changed what | [`audit`](cli/users-tokens-and-audit.md#audit) | [Audit log](tui/users-tokens-and-audit.md#audit-log) | [Audit log](web/users-tokens-and-audit.md#audit-log) |
| Get alerts | [`notification`](cli/notifications-metrics-and-syslog.md) | [Notifications](tui/notifications-metrics-and-syslog.md#notifications) | [Notifications](web/notifications-metrics-and-syslog.md#notifications) |
| Connect Prometheus | [`metrics set`](cli/notifications-metrics-and-syslog.md#metrics-set) | [Monitoring](tui/notifications-metrics-and-syslog.md#monitoring) | [Monitoring](web/notifications-metrics-and-syslog.md#monitoring) |
| Send events to a log server | [`syslog set`](cli/notifications-metrics-and-syslog.md#syslog-set) | [Log server](tui/notifications-metrics-and-syslog.md#log-server) | [Log server](web/notifications-metrics-and-syslog.md#log-server) |
| Connect a DNS provider | [`dns provider`](cli/dns.md#example-connect-a-provider) | [Connect](tui/dns.md#connect-a-provider) | [Connect](web/dns.md#connect-a-provider) |
| Let a domain lead to this server | [`dns link`](cli/dns.md#dns-link) | [Records of an application](tui/dns.md#dns-records-of-an-application) | [Records of an application](web/dns.md#dns-records-of-an-application) |
| Manage DNS records | [`dns records`](cli/dns.md#dns-records) | [Records](tui/dns.md#manage-records) | [Records](web/dns.md#manage-records) |
| Choose how long data is kept | [`data set`](cli/data-and-privacy.md#data-set) | [Change it](tui/data-and-privacy.md#change-it) | [Keep](web/data-and-privacy.md#how-long-to-keep-things) |
| Make a backup | [`backup create`](cli/backup-and-restore.md#backup-create) | [Back up now](tui/backup-and-restore.md#back-up-now) | [Back up now](web/backup-and-restore.md#back-up-now) |
| Restore a backup from this server | [`backup restore`](cli/backup-and-restore.md#backup-restore) | [Restore](tui/backup-and-restore.md#restore) | [Restore](web/backup-and-restore.md#restore) |
| Restore on a new server | [`restore`](cli/backup-and-restore.md#restore) | Not in the TUI | Not in the panel |
| Install a new version | [`update`](cli/updates.md) | [Install](tui/updates.md#install-a-new-version) | [Install](web/updates.md#install-a-new-version) |
| Go back to the previous version of the program | [`update rollback`](cli/updates.md#update-rollback) | Not in the TUI | Not in the panel |
| Undo a change of the settings | [`config rollback`](cli/configuration-and-history.md#config-rollback) | [Undo](tui/configuration-and-history.md#undo-a-mistake) | [Undo](web/configuration-and-history.md#undo-a-mistake) |
| Check a configuration file before using it | [`config check`](cli/configuration-and-history.md#config-check) | [Use a file](tui/configuration-and-history.md#use-a-file) | [Edit as text](web/configuration-and-history.md#edit-as-text) |
| Look for weak spots | [`doctor`](cli/security-check-and-cluster.md#doctor) | [Security check](tui/security-check-and-cluster.md#security-check) | [Security check](web/security-check-and-cluster.md#security-check) |
| Set up several servers | [`cluster init`](cli/security-check-and-cluster.md#cluster-init) | Shows them only | Shows them only |

A program can do the same work through the [HTTP API](../api/README.md).

---

Previous: [Releases](../releases.md) · Next: [CLI tutorial](cli/README.md)
