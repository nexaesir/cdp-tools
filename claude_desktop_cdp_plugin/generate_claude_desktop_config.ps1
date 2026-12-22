<#
.SYNOPSIS
  Generate/merge Claude Desktop MCP config for Nexaesir CDP tools (Windows helper).
.DESCRIPTION
  Calls the Python generator (via WSL by default) to produce/merge mcpServers
  bound to a CDP port, and can write to %APPDATA%\Claude\claude_desktop_config.json.
  Restart Claude Desktop after writing.
.EXAMPLE
  .\generate_claude_desktop_config.ps1 -Port 9222 -Distro Ubuntu -Merge -Write
#>
param(
  [int]$Port = 9222,
  [string]$Distro = "Ubuntu",
  [ValidateSet("wsl","windows")][string]$Mode = "wsl",
  [string]$WslRepo = "/home/felipe_arroyo/cdp_tools",
  [switch]$Merge,
  [switch]$Write,
  [string]$GeneratorPath = "/home/felipe_arroyo/cdp_tools/claude_desktop_cdp_plugin/generate_claude_desktop_config.py"
)

$pyArgs = @("python3", $GeneratorPath, "--port", "$Port", "--mode", $Mode, "--distro", $Distro, "--wsl-repo", $WslRepo)
if ($Merge) { $pyArgs += "--merge" }
if ($Write) { $pyArgs += @("--write", "$env:APPDATA\Claude\claude_desktop_config.json") }

if ($Mode -eq "wsl" -or $true) {
  $cmd = "wsl.exe -d $Distro -- " + ($pyArgs -join ' ')
  Write-Host "[claude-cdp-plugin] running: $cmd"
  iex $cmd
} else {
  & python $GeneratorPath --port $Port --mode $Mode $(if($Merge){"--merge"}) $(if($Write){@("--write","$env:APPDATA\Claude\claude_desktop_config.json")})
}

Write-Host "[claude-cdp-plugin] If config changed, fully restart Claude Desktop."
