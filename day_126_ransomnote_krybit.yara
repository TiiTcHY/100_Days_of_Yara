rule ransomnote_krybit
{
  meta:
    description = "Detects Krybit ransomware ransom note (README-RECOVER.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/krybit"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Krybit"

  strings:
    $s1 = "--KRYBIT" nocase
    $s2 = "krybitxdpxohsmjooeb3gbgpmdddreh6mnflzac6bnezz74b7yje67yd" nocase
    $s3 = "krybitx3fh5krdnhegyp2ob3lhizsaiadturtio3ginf7it5gsdgu2yd" nocase
    $s4 = "krybitqsdzwmhnitvwuhvsntfgf2wrhxveyxroxpc44c6gkft2cqldyd" nocase
    $s5 = "krybieodq754vlwufrsuxaswxb5zpxyibaawmed2jaduoz2e5m56hmid" nocase

  condition:
    2 of them
}
