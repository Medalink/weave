# Weave

Weave is a Windows x64 tray client for AnyConnect gateways that support SAML single sign-on and CSTP over TLS. Split tunnels carry IPv4 traffic for the selected routes through Wintun. In full-tunnel mode, Weave also tries to block IPv6 traffic with routes for `::/1` and `8000::/1` to prevent leaks.

## Connect

1. Open **Settings**. Enter the gateway hostname, such as `vpn.example.com`, without a scheme, port or path. Enter a group if your VPN administrator requires one.
2. Confirm the **Trusted sign-in origin** with your administrator. The default is `https://login.microsoftonline.com`. Leave the password blank to sign in manually.
3. Select **Save profile**. If prompted, select **Relaunch as admin** so Weave can configure the adapter, routes and DNS.
4. Select **Connect** if the connection has not already started. Complete any prompts in the sign-in window.

With **Auto-reconnect** on, opening Weave as administrator starts a saved connection when Wintun is available. After a network interruption, Weave retries at increasing intervals up to 60 seconds. Select **Cancel** during an attempt or **Disconnect** in the title bar while connected to stop retries for the current run. Turn off **Auto-reconnect** in **Settings** to prevent a connection on the next launch.

Closing the window leaves Weave in the tray. Select **Quit** in the tray menu to disconnect and exit.

## Local data

Weave stores the profile, including the username, and an activity log under `%APPDATA%\com.medalink.weave`. It uses a separate WebView2 profile for SAML cookies. The password lives in Windows Credential Manager under the gateway, trusted origin and username. With auto-fill enabled, Weave can fill and submit the saved credentials at the trusted origin.

Disconnect before changing profiles. To remove credentials for the current profile, use **Clear password** before changing the host, origin or username. **Clear SAML cookies** removes the local sign-in profile.

## Build on Windows

Install the Rust MSVC toolchain, Visual Studio C++ build tools and WebView2. The pinned Rust toolchain and Cargo lockfile are in this repository. Cargo also needs access to the pinned [fleet-updater](https://github.com/Medalink/fleet-kit) dependency.

```powershell
cargo build --locked --release --manifest-path desktop/Cargo.toml
desktop/target/release/weave.exe --verify-vault
desktop/target/release/weave.exe --verify-wintun
```

The vault probe creates and deletes a synthetic entry. The Wintun probe checks the bundled library and reports the running driver version if available. Neither probe opens a VPN connection.

Use Tauri CLI v2 to build the NSIS installer with `cargo tauri build --bundles nsis` from `desktop`. Release signing uses `TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`. Keep the private key outside the checkout. Forks should configure their own public key and release feed in `desktop/tauri.conf.json`.

**Check for updates** reads the [beta manifest](https://github.com/Medalink/weave/releases/download/beta-channel/latest.json) on beta builds. A published manifest points to a versioned installer. Weave verifies its updater signature before installation.

## Checks

```powershell
roster app check
cargo fmt --manifest-path desktop/Cargo.toml -- --check
cargo clippy --manifest-path desktop/Cargo.toml --all-targets -- -D warnings
```

## License

Weave is licensed under [GPL-3.0-only](LICENSE). The bundled Wintun 0.14.1 binary is distributed under the [WireGuard prebuilt binaries license](desktop/resources/WINTUN-LICENSE.txt). Signal and the bundled fonts retain their [own licenses](ui/signal/).
