# Windows

## Install once

In PowerShell:

```powershell
winget install Rustlang.Rustup
winget install OpenJS.NodeJS.LTS
winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

WebView2 is already part of Windows 11. Open a new PowerShell window afterwards.

## Run

From the project folder:

```powershell
npm install
npm run windows
```

The first build takes several minutes. `npm run windows:build` makes an installer in `target\release\bundle\nsis\`.

## Signing in

Automatic sign-in uses `%USERPROFILE%\.ssh\config`, its key files and the Windows `ssh-agent` service.
Tailscale SSH hosts need Tailscale running on the PC.

Mosh and tmux are not available on Windows.
