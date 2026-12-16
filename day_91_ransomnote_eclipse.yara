rule ransomnote_eclipse
{
  meta:
    description = "Detects Eclipse ransomware ransom note (RECOVERY_MY_NETWORK.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/eclipse"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Eclipse"

  strings:
    $s1 = "We use post-quantum encryption Chacha20 + Kyber" nocase
    $s2 = "eclipse4g5kxfwsvpu4qx5sdcnrji6gxl5gt67bucjlgt35g7akvjoid.onion" nocase
    $s3 = "you must purchase our recovery service" nocase
    $s4 = "stored on our Tor CDN servers" nocase

  condition:
    2 of ($s*)
}
