rule ransomnote_synapse
{
  meta:
    description = "Detects Synapse ransomware ransom note ([id].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/synapse"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Synapse"

  strings:
    $s1 = "=== Synapse Ransomware ===" nocase
    $s2 = "ugoakjk3v6hop3epjhdgn4num43ndb5glgixhraeg2xm455gxqtu2qid.onion" nocase
    $s3 = "Enter this UID in the input" nocase
    $s4 = "any interfere of third party companies/individuals is tantamount to scamming you" nocase

  condition:
    3 of ($s*)
}
