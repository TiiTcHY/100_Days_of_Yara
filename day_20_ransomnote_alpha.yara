rule ransomnote_alpha
{
  meta:
    description = "Detects Alpha ransomware ransom note ([id]-Readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/alpha"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Alpha"

  strings:
    $s1 = "-=-=-=- Alpha ransomware -=-=-=-" nocase
    $s2 = "mydatae2d63il5oaxxangwnid5loq2qmtsol2ozr6vtb7yfm5ypzo6id" nocase
    $s3 = "-=- Your data have been stolen and encrypted -=-" nocase
    $s4 = "Your personal decryption key:" nocase

  condition:
    2 of ($s*)
}
