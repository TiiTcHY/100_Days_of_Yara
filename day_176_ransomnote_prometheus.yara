rule ransomnote_prometheus
{
  meta:
    description = "Detects Prometheus ransomware ransom note (prometheus.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/prometheus"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Prometheus"

  strings:
    $s1 = "YOUR COMPANY NETWORK HAS BEEN HACKED" nocase
    $s2 = "promethw27cbrcot.onion" nocase
    $s3 = "Your files are safe! Only modified.(AES)" nocase
    $s4 = "Fully automatic decryptor, all your data will be recovered within a few hours" nocase
    $s5 = "You will can send us 2-3 non-important files" nocase
    $s6 = "ticket.php?track=" nocase

  condition:
    3 of them
}
