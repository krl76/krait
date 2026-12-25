rule Krait_Test_EICAR
{
    meta:
        description = "Detects the standard 68-byte EICAR anti-malware test signature encoded strictly as hex bytes"
        severity = 100
        critical = true
        author = "Krait"
        license = "Apache-2.0"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
        date = "2026-12-25"
    strings:
        $eicar_hex = {
            58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34
            28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D
            53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55
            53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A
        }
    condition:
        filesize <= 1MB and
        $eicar_hex
}
