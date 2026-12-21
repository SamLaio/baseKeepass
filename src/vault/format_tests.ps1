$ErrorActionPreference = 'Stop'
$null = [Reflection.Assembly]::LoadFrom($env:TEST_EXE)
$key = [KeePassLib.Keys.CompositeKey]::new()
$key.AddUserKey([KeePassLib.Keys.KcpPassword]::new('fixture'))
$fmt = [KeePassLib.Serialization.KdbxFormat]::Default
foreach ($minor in 0, 1) {
    $path = Join-Path $env:TEST_DIR "4.$minor.kdbx"
    $db = [KeePassLib.PwDatabase]::new()
    $db.New([KeePassLib.Serialization.IOConnectionInfo]::new(), $key)
    $kdbx = [KeePassLib.Serialization.KdbxFile]::new($db)
    if ($env:TEST_PHASE -eq 'create') {
        $db.KdfParameters = [KeePassLib.Cryptography.KeyDerivation.Argon2Kdf]::new(
            [KeePassLib.Cryptography.KeyDerivation.Argon2Type]::D).GetDefaultParameters()
        if ($minor) { $db.RootGroup.Tags.Add('KDBX41Test') }
        $entry = [KeePassLib.PwEntry]::new($true, $true)
        $entry.Strings.Set('Title', [KeePassLib.Security.ProtectedString]::new($false, 'original'))
        $entry.Strings.Set('Password', [KeePassLib.Security.ProtectedString]::new($true, 'synthetic'))
        $db.RootGroup.AddEntry($entry, $true)
        $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
        try { $kdbx.Save($stream, $null, $fmt, $null) } finally { $stream.Dispose() }
    } else {
        $stream = [IO.File]::OpenRead($path)
        try { $kdbx.Load($stream, $fmt, $null) } finally { $stream.Dispose() }
        $entry = $db.RootGroup.Entries.GetAt(0)
        if ($entry.Strings.ReadSafe('Title') -cne 'edited' -or
            $entry.Strings.ReadSafe('Password') -cne 'synthetic' -or
            $entry.History.GetAt(0).Strings.ReadSafe('Title') -cne 'original' -or
            $db.RootGroup.Tags.Count -ne $minor) { throw "Content changed in 4.$minor" }
    }
    if ([BitConverter]::ToUInt32([IO.File]::ReadAllBytes($path), 8) -ne (0x40000 + $minor)) {
        throw "Unexpected file version 4.$minor"
    }
    Write-Output "$env:TEST_PHASE 4.$minor OK"
}
