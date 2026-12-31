# Desktop screenshots

`01`–`30` come from a real run of the desktop app on macOS (`duit_tour_real_vault_screens` in
`apps/deadbolt-ui/tour_tests.blood`): it brings over an old Rust Deadbolt folder (the `alpha`
fixture, two vaults), adds every item type, imports a 1Password CSV, pairs a `deadbolt` CLI with a
four-word code over the dev relay, syncs both ways, resolves a conflict made on both devices,
revokes the CLI and locks. `demo-*` are sample-data screens from `duit_retina_coretext_screens_and_viewports`.

Regenerate on a Mac:

```sh
blood --no-color build deadbolt_cli.main -o .build/deadbolt
T=/tmp/deadbolt-tour; rm -rf $T; mkdir -p $T; cp -R pkg/db_legacy/fixtures/alpha $T/old
DEADBOLT_UI_TOUR_DIR=$T DEADBOLT_UI_TOUR_CLI=$PWD/.build/deadbolt DEADBOLT_UI_TOUR_LEGACY=$T/old \
DEADBOLT_UI_TOUR_LEGACY_PASS=fixture-alpha-pass \
blood --no-color test --engine native --timeout=deadbolt_ui.duit_tour_real_vault_screens=1500 apps/deadbolt-ui -k duit_tour_real
# shots in $T/shots (2x); docs/shots holds them at 1080 px wide
```
