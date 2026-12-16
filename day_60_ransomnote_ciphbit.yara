rule ransomnote_ciphbit
{
  meta:
    description = "Detects CiphBit ransomware ransom note (___CiphBit___.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ciphbit"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "CiphBit"

  strings:
    $s1 = "CiphBit Locker" nocase
    $s2 = "ciphbitbj4qxxhyzgzmwwjngwv4jw6sjltwalqitktrpayiusveawmqd" nocase
    $s3 = "ciphbitqyg26jor7eeo6xieyq7reouctefrompp6ogvhqjba7uo4xdid" nocase
    $s4 = "CiphBit Tor Data Leak Blog" nocase

  condition:
    2 of ($s*)
}
