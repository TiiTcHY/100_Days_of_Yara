rule ransomnote_bytesfromheaven
{
  meta:
    description = "Detects BytesFromHeaven ransomware ransom note ([key]_Link.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/bytesfromheaven"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BytesFromHeaven"

  strings:
    $s1 = "BytesFromHeaven" nocase
    $s2 = "Hello, as you already know, this computer is encrypted." nocase
    $s3 = "jhjqe4vmwfpmjgrminvt7hx7jmcmw2lw45emqmdqyjkvux2eh5lujnyd.onion" nocase
    $s4 = "And your wallpaper back." nocase
    $s5 = "we can give you a game that you can play" nocase

  condition:
    2 of ($s*)
}
