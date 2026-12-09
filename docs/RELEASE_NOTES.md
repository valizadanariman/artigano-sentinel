# Artigano Sentinel v1.0.1

The existing local SOC workspace now opens in a native desktop window instead of launching a browser by default.

- PyWebView hosts the existing HTML/CSS/JS interface in its own app window.
- Closing the window stops the loopback service and closes the local database cleanly.
- `--browser` retains an explicit browser mode; `--no-browser` remains available for headless tests.
- Windows builds are GUI executables, and macOS builds are app bundles.
- Linux requires GTK 3 and WebKit2GTK 4.1 runtime libraries; Windows requires Microsoft Edge WebView2 Runtime.

Release assets cover Windows x64, Linux x64/ARM64 and macOS Intel/Apple Silicon. Binaries are unsigned and macOS builds are not notarized. This release does not add native mobile or enterprise SIEM support.

## Previous version

The original v1.0.0 release remains available and unchanged: https://github.com/valizadanariman/artigano-sentinel/releases/tag/v1.0.0
