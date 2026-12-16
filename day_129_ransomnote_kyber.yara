rule ransomnote_kyber
{
  meta:
    description = "Detects Kyber ransomware ransom note (READ_ME_NOW.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/kyber"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Kyber"

  strings:
    $s1 = "attacked by Kyber Ransomware" nocase
    $s2 = "X25519 and Kyber1024" nocase
    $s3 = "mlnmlnnrdhcaddwll4zqvfd2vyqsgtgj473gjoehwna2v4sizdukheyd" nocase
    $s4 = "kyblogtz6k3jtxnjjvluee5ec4g3zcnvyvbgsnq5thumphmqidkt7xid" nocase
    $s5 = "WE HAVE A FLASH DRIVE WITH BACKUPS ON THE ADMIN'S NECK" nocase

  condition:
    3 of ($s*)
}
