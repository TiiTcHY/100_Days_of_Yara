rule ransomnote_bianlian
{
  meta:
    description = "Detects BianLian ransomware ransom note (Look at this instruction.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/bianlian"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BianLian"

  strings:
    $s1 = "swikipedia@onionmail.org" nocase
    $s2 = "bianlianlbc5an4kgnay3opdemgcryg2kpfcbgczopmm3dnbz3uaunad" nocase
    $s3 = "bianlivemqbawcco4cx4a672k2fip3guyxudzurfqvdszafam3ofqgqd" nocase
    $s4 = "A4B3B0845DA242A64BF17E0DB4278EDF85855739667D3E2AE8B89D5439015F07E81D12D767FC" nocase
    $s5 = "Your network systems were attacked and encrypted. Contact us in order to restore your data." nocase

  condition:
    1 of ($s*)
}
