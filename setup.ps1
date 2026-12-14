[CmdletBinding()]
param([switch]$NoLaunch, [switch]$Compatible)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$appPython = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$managedPython = Join-Path $env:LOCALAPPDATA 'HashBreaker\Python314\python.exe'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$toolsetComponent = 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'

function Invoke-PythonStep {
    param([string]$Path, [string[]]$Arguments, [switch]$Quiet)

    # Use the exit code even when PowerShell treats stderr as an error.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 1
    if ($Quiet) {
        & $Path @Arguments *> $null
    } else {
        & $Path @Arguments 2>&1 | ForEach-Object { Write-Host "$_" }
    }
    return $global:LASTEXITCODE
}

function Test-HashBreakerPython([string]$Path, [switch]$ProjectEnvironment) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    try {
        $check = @'
import sys
import sysconfig
from pathlib import Path

if sys.version_info < (3, 10) or sysconfig.get_platform() != 'win-amd64':
    sys.exit(1)
if sys.argv[1] != '-':
    prefix = Path(sys.prefix).resolve()
    if prefix != Path(sys.argv[1]).resolve():
        sys.exit(1)
    options = dict(
        (key.strip().lower(), value.strip().lower())
        for key, separator, value in (
            line.partition('=') for line in (prefix / 'pyvenv.cfg').read_text(encoding='utf-8').splitlines()
        )
        if separator
    )
    sys.exit(options.get('include-system-site-packages') != 'false')
'@
        $prefix = if ($ProjectEnvironment) { Join-Path $PSScriptRoot '.venv' } else { '-' }
        $code = Invoke-PythonStep -Path $Path -Arguments @('-I', '-B', '-c', $check, $prefix) -Quiet
        return $code -eq 0
    } catch { return $false }
}

function Find-HashBreakerPython {
    $paths = @($managedPython)
    $paths += @(Get-Command python.exe -CommandType Application -All -ErrorAction SilentlyContinue |
        Where-Object { $_.Source -notmatch '[\\/]Microsoft[\\/]WindowsApps[\\/]' } |
        ForEach-Object { $_.Source })
    foreach ($key in @('HKCU:\Software\Python\PythonCore', 'HKLM:\Software\Python\PythonCore')) {
        foreach ($version in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue | Sort-Object PSChildName -Descending)) {
            $install = Get-Item -LiteralPath (Join-Path $version.PSPath 'InstallPath') -ErrorAction SilentlyContinue
            if ($install) {
                $exe = $install.GetValue('ExecutablePath')
                if (-not $exe -and $install.GetValue('')) { $exe = Join-Path ($install.GetValue('')) 'python.exe' }
                if ($exe) { $paths += $exe }
            }
        }
    }
    foreach ($candidate in $paths) {
        if (Test-HashBreakerPython $candidate) { return $candidate }
    }
    $launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue
    if ($launcher) {
        foreach ($line in (& $launcher.Source -0p 2>$null)) {
            if ($line -match '(?<python>[A-Z]:[\\/].*?python\.exe)\s*$' -and (Test-HashBreakerPython $Matches.python)) {
                return $Matches.python
            }
        }
    }
}

function Invoke-VerifiedInstaller {
    param([string]$Name, [string]$Url, [string]$Publisher, [string]$Arguments, [string]$Sha256)

    $download = Join-Path ([IO.Path]::GetTempPath()) ('hashbreaker-' + [guid]::NewGuid().ToString('N') + '.exe')
    try {
        Write-Host "Descargando $Name..."
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $download -TimeoutSec 300
        if ($Sha256 -and (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash -ne $Sha256) {
            throw "El instalador de $Name no coincide con la suma SHA-256 publicada."
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $download
        if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
            $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ne $Publisher) {
            throw "No se pudo verificar la firma de $Name ($($signature.Status))."
        }
        Write-Host "Instalando $Name..."
        $installer = Start-Process -FilePath $download -ArgumentList $Arguments -Wait -PassThru
        if ($installer.ExitCode -in 1641, 3010) { throw "Windows solicita reiniciar tras instalar $Name. Ejecuta setup.cmd de nuevo despues del reinicio." }
        if ($installer.ExitCode -ne 0) { throw "El instalador de $Name devolvio el codigo $($installer.ExitCode)." }
    } finally {
        if (Test-Path -LiteralPath $download -PathType Leaf) { Remove-Item -LiteralPath $download -Force -ErrorAction SilentlyContinue }
    }
}

function Install-HashBreakerPython {
    $target = Split-Path -Parent $managedPython
    $installerLog = Join-Path ([IO.Path]::GetTempPath()) "hashbreaker-python-$PID.log"
    $arguments = '/passive InstallAllUsers=0 Include_launcher=0 Include_pip=1 Include_test=0 Include_doc=0 Include_tcltk=0 Shortcuts=0 PrependPath=0 TargetDir="{0}" /log "{1}"' -f $target, $installerLog
    Write-Host "Registro del instalador de Python: $installerLog"
    Invoke-VerifiedInstaller -Name 'Python 3.14.11 (x64)' `
        -Url 'https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.exe' `
        -Publisher 'Python Software Foundation' `
        -Sha256 '6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae' `
        -Arguments $arguments
}

function Find-CompilerEnvironment {
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        $visualStudio = & $vswhere -latest -products '*' -requires $toolsetComponent -property installationPath | Select-Object -First 1
        if ($visualStudio) {
            $vcvars = Join-Path $visualStudio 'VC\Auxiliary\Build\vcvars64.bat'
            if (Test-Path -LiteralPath $vcvars -PathType Leaf) { return $vcvars }
        }
    }
}

function Test-WindowsSdk {
    $kits = @()
    if ($env:WindowsSdkDir) { $kits += $env:WindowsSdkDir }
    if (${env:ProgramFiles(x86)}) { $kits += (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10') }
    foreach ($key in @('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots', 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots')) {
        $property = Get-ItemProperty -LiteralPath $key -Name KitsRoot10 -ErrorAction SilentlyContinue
        if ($property -and $property.KitsRoot10) { $kits += $property.KitsRoot10 }
    }
    foreach ($root in $kits | Select-Object -Unique) {
        $lib = Join-Path $root 'Lib'
        if (-not (Test-Path -LiteralPath $lib -PathType Container)) { continue }
        foreach ($version in Get-ChildItem -LiteralPath $lib -Directory) {
            if ((Test-Path -LiteralPath (Join-Path $version.FullName 'um\x64\bcrypt.lib') -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $root "Include\$($version.Name)\um\Windows.h") -PathType Leaf)) { return $true }
        }
    }
    return $false
}

function Install-HashBreakerBuildTools {
    $arguments = '--passive --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --add {0} --add Microsoft.VisualStudio.Component.Windows11SDK.26100' -f $toolsetComponent
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        $existing = & $vswhere -latest -products Microsoft.VisualStudio.Product.BuildTools -version '[17.0,18.0)' -property installationPath | Select-Object -First 1
        if ($existing) { $arguments = 'modify --installPath "{0}" {1}' -f $existing, $arguments }
    }
    Write-Host 'Windows puede pedir permiso de administrador para instalar el compilador de C++ y el SDK.'
    Invoke-VerifiedInstaller -Name 'Visual Studio 2022 Build Tools (C++ x64)' `
        -Url 'https://aka.ms/vs/17/release/vs_BuildTools.exe' `
        -Publisher 'Microsoft Corporation' -Arguments $arguments
}

function Invoke-EngineBuild {
    $vcvars = Find-CompilerEnvironment
    $toolsOnPath = $env:VSCMD_ARG_TGT_ARCH -eq 'x64' -and (Get-Command cl.exe -ErrorAction SilentlyContinue)
    if ((-not $vcvars -and -not $toolsOnPath) -or -not (Test-WindowsSdk)) {
        Install-HashBreakerBuildTools
        $vcvars = Find-CompilerEnvironment
        if (-not $vcvars -or -not (Test-WindowsSdk)) { throw 'No aparecen el compilador x64 y el SDK de Windows tras la instalacion.' }
    }
    $command = if ($vcvars) { 'call "{0}" && call engine\build.cmd' -f $vcvars } else { 'call engine\build.cmd' }
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $env:ComSpec
    $start.Arguments = '/d /s /c "' + $command + '"'
    $start.WorkingDirectory = $PSScriptRoot
    $start.UseShellExecute = $false
    $build = [Diagnostics.Process]::Start($start)
    try {
        $build.WaitForExit()
        if ($build.ExitCode -ne 0) { throw "La compilacion del motor C++ devolvio el codigo $($build.ExitCode)." }
    } finally { $build.Dispose() }
}

$log = Join-Path ([IO.Path]::GetTempPath()) "HashBreaker-setup-$PID.log"
$stage = 'comprobar la carpeta del proyecto'
$transcribing = $false
$result = 0
try {
    Start-Transcript -LiteralPath $log | Out-Null
    $transcribing = $true
    Set-Location -LiteralPath $PSScriptRoot
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'HashBreaker necesita Windows de 64 bits.' }
    foreach ($file in @('main.py', 'requirements.txt', 'hashbreaker\app.py', 'hashbreaker\core\check_requirements.py', 'hashbreaker\core\native_backend.py', 'engine\build.cmd', 'engine\hashbreaker_core.cpp', 'engine\opencl_backend.cpp', 'engine\opencl_backend.hpp', 'engine\kernels\hashbreaker.cl')) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Falta $file. Extrae o descarga la carpeta completa antes de continuar." }
    }

    $stage = 'preparar Python'
    if (-not (Test-HashBreakerPython $appPython -ProjectEnvironment)) {
        $python = Find-HashBreakerPython
        if (-not $python) {
            Install-HashBreakerPython
            $python = $managedPython
            if (-not (Test-HashBreakerPython $python)) { throw 'No se pudo abrir el Python x64 instalado.' }
        }
        Write-Host "Python: $python"
        if (Test-Path -LiteralPath '.venv') {
            $backup = '.venv.previous-' + [guid]::NewGuid().ToString('N')
            Rename-Item -LiteralPath '.venv' -NewName $backup
            Write-Host "Entorno anterior guardado en $backup."
        }
        $code = Invoke-PythonStep -Path $python -Arguments @('-I', '-B', '-m', 'venv', '.venv')
        if ($code -ne 0 -or -not (Test-HashBreakerPython $appPython -ProjectEnvironment)) { throw 'No se pudo crear el entorno .venv.' }
    }

    $stage = 'instalar las dependencias de Python'
    $requirementsCheck = @('-E', '-B', '-m', 'hashbreaker.core.check_requirements')
    if ((Invoke-PythonStep -Path $appPython -Arguments $requirementsCheck -Quiet) -ne 0) {
        if ((Invoke-PythonStep -Path $appPython -Arguments @('-I', '-B', '-m', 'pip', '--version') -Quiet) -ne 0) {
            $code = Invoke-PythonStep -Path $appPython -Arguments @('-I', '-B', '-m', 'ensurepip', '--upgrade')
            if ($code -ne 0) { throw 'No se pudo preparar pip.' }
        }
        $code = Invoke-PythonStep -Path $appPython -Arguments @(
            '-I', '-B', '-m', 'pip', '--disable-pip-version-check', 'install', '--only-binary=:all:', '-r', 'requirements.txt'
        )
        if ($code -ne 0) { throw 'pip no pudo instalar los paquetes de requirements.txt.' }
    }
    if ((Invoke-PythonStep -Path $appPython -Arguments $requirementsCheck) -ne 0) { throw 'Las dependencias no coinciden con requirements.txt.' }

    $stage = 'preparar el motor C++'
    $engineCheck = @('-E', '-B', '-m', 'hashbreaker.core.native_backend')
    if ((Invoke-PythonStep -Path $appPython -Arguments $engineCheck -Quiet) -ne 0) {
        Invoke-EngineBuild
    }
    if ((Invoke-PythonStep -Path $appPython -Arguments $engineCheck) -ne 0) { throw 'No se pudo iniciar el motor C++ compilado.' }
    $stage = 'comprobar el arranque de HashBreaker'
    $startupCheck = @('-E', '-B', '-c', 'from hashbreaker.app import run_application')
    if ((Invoke-PythonStep -Path $appPython -Arguments $startupCheck -Quiet) -ne 0) {
        $null = Invoke-PythonStep -Path $appPython -Arguments $startupCheck
        throw 'No se pudo cargar la interfaz de HashBreaker.'
    }
    if ($NoLaunch) { Write-Host 'HashBreaker esta preparado.' }
} catch {
    $result = 1
    Write-Host "Error al $stage. $($_.Exception.Message)" -ForegroundColor Red
    if ($transcribing) { Write-Host "Registro: $log" }
} finally {
    if ($transcribing) { Stop-Transcript | Out-Null }
}

if ($result -eq 0 -and -not $NoLaunch) {
    $displayArguments = @()
    if ($Compatible) { $displayArguments += '--compatible' }
    & $appPython -E -B main.py @displayArguments
    exit $LASTEXITCODE
}
exit $result
