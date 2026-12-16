rule ransomnote_auditteam
{
  meta:
    description = "Detects Audit Team ransomware ransom note ([rand].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/auditteam"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Audit Team"

  strings:
    $s1 = "[ AUDIT LOG: SEVERE INFRASTRUCTURE COMPROMISE VERIFIED ]" nocase
    $s2 = "private Remediation Window" nocase
    $s3 = "OPTION B (PUBLIC TRANSPARENCY)" nocase
    $s4 = "Use your Audit ID to contact us" nocase

  condition:
    2 of ($s*)
}
