rule ransomnote_mortar
{
  meta:
    description = "Detects Mortar ransomware ransom note (README-[pass].txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/mortar"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Mortar"

  strings:
    $s1 = "hpo7htcpddfanilknttsymttzfr4usxwjycjpazkleggnvry5bngszyd" nocase
    $s2 = "BACKUP LINK TO SUPPORT TEAM" nocase
    $s3 = "military grade encryption algorithms (AES-256 and RSA-2048)" nocase
    $s4 = "TO RESTORE YOUR FILES CONTACT US VIA TOR BROWSER" nocase

  condition:
    2 of ($s*)
}
