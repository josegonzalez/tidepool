# UI layout and design decisions

The designs below were reviewed and chosen in Claude Design (#25). The PRD's §12 and §14 describe the result; this page links the canvases and lists what was picked, for anyone building or changing a page.

## Canvases

- [Visual language](https://claude.ai/artifact/PBNxt5ForNCuvNT3nw4j3q) - variant A, Tide classic.
- [Main screens](https://claude.ai/artifact/EM7RGvSqe2tbvyPGL64vD5) - activity layout B, server detail layout B, and the session player, template editor, fleet, hosts, access and host profile editor as drawn.
- [Mobile layouts](https://claude.ai/artifact/M6DhqDjeu61o2TzehoCoBt) - activity, server detail, the slide-in menu, and web terminal key bar B.
- [CLI output](https://claude.ai/artifact/5ibpcu4h6NV8WG2cHwBZ9F) - variant A, quiet lines.

## Rules

- **Theme.** Tide, as in Logpond: every color comes from the role tokens in the base stylesheet, written `light-dark(<light>, <dark>)`. Feature stylesheets never use raw colors or font stacks.
- **Server states.** A colored dot followed by the state's name: running green, provisioning and bootstrapping blue, stopped muted, failed red, paused amber.
- **Timers.** Outlined monospace chips (`idle 52m`, `life 21h`). Within the warning window a chip turns amber; in the final minute it turns red. Paused is an amber chip (`paused until 18:00`).
- **Terminal and player.** The IBM Plex Mono font, on the theme's panel color, so the terminal is light in the light theme and dark in the dark theme.
- **Activity page.** Your server cards first, in a grid with quota use and a new-server tile, then the activity feed with whose-activity and kind filters.
- **Server detail.** One page: sessions, previews, storage and the progress log in the main column; timers (with Pause and Extend), details and sharing in a side column. The header has Open web terminal, Copy ssh command, More connect options, Stop and Terminate.
- **Servers list and new-server form.** Not drawn in the canvases; chosen by the user and the lead (#135). The list (`/vms`) is one table card in the fleet page's style (server, template, region, state, created, and the owner under an admin's All), with a state filter that includes terminated, a Mine and All filter for admins, and "Load more"; on phones each row becomes a card. The form (`/vms/new`) is a card in the account pages' style with label-and-field rows for name, template and region, the region row following the template picked; options whose features haven't arrived are left out rather than shown disabled. The detail page and the cards likewise leave out sections and buttons until their features exist, and a running card offers Stop until Connect and Pause replace it.
- **Account pages.** Not drawn in the canvases; chosen by the user (#27). An "Account" heading with a tab per page, each at its own URL: Profile (`/account`), SSH keys (`/account/keys`), API tokens (`/account/tokens`) and Password (`/account/password`). Each page is cards with a header row, label-and-field form rows and tables, as in the Access screen. On phones the tabs scroll sideways, form rows stack, and each table row becomes a card of its own.
- **Admin pages.** Not drawn in the canvases; chosen by the user (#28). A left sidebar lists Users (`/admin/users`), Invites (`/admin/invites`), Groups (`/admin/groups`), Permission sets (`/admin/permission-sets`), Templates (`/admin/templates`, whose list and editor share the sidebar) and Audit log (`/admin/audit`), with the current page highlighted; the page's heading and cards sit on the right, in the account pages' card style, with list pages linking to a page per user, group and permission set. The top bar's Admin link goes to the users page and is shown only to admins. The fleet and the other admin pages join the sidebar with their features. Below tablet width the sidebar collapses into a menu button above the page that opens its links; on phones form rows stack and each table row becomes a card of its own.
- **Mobile.** Server cards become a sideways strip above the feed; server detail stacks under a two-by-two action grid; the top bar's links move into a slide-in menu with the theme switch; touch targets are at least 44px.
- **Web terminal key bar.** Two fixed rows of six keys: Esc, Tab, Ctrl, Alt, up, hide keyboard; `|`, `~`, `/`, left, down, right.
- **CLI.** One line per step with a checkmark or a cross and its duration, then a one-line summary with the timers. A failure says what happened, what was cleaned up, and the commands to run next. Tables are aligned columns with the state word in its color; `--plain` and `--json` follow cli-skeleton.
