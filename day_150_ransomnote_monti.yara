rule ransomnote_monti
{
  meta:
    description = "Detects Monti ransomware ransom note (readme.txt, bidon_readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/monti"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Monti"

  strings:
    $s1 = "mblogci3rudehaagbryjznltdp33ojwzkq6hn2pckvjq33rycmzczpid" nocase
    $s2 = /encrypted by (MONTI|BIDON) strain/ nocase

  condition:
    any of ($s1, $s2)
}
