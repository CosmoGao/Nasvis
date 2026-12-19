[CmdletBinding()]
param(
    [string]$Agent,
    [string]$Dest,
    [string]$Skill,
    [switch]$All,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
$options = @('-I', '-S', '-B', '-X', 'utf8', (Join-Path $PSScriptRoot 'install.py'))
if ($Agent) { $options += "--agent=$Agent" }
if ($Dest)  { $options += "--dest=$Dest" }
if ($Skill) { $options += "--skill=$Skill" }
if ($All)   { $options += '--all' }
if ($Help)  { $options += '--help' }

if (Get-Command py -CommandType Application -ErrorAction SilentlyContinue) {
    & py -3 @options
} elseif (Get-Command python3 -CommandType Application -ErrorAction SilentlyContinue) {
    & python3 @options
} else {
    & python @options
}
exit $LASTEXITCODE
