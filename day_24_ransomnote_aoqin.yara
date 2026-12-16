rule ransomnote_aoqin
{
  meta:
    description = "Detects AoQin ransomware ransom note (credits.jpg)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/aoqin"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "AoQin"

  strings:
    $s1 = "we are AoQin Group" nocase
    $s2 = "aoqinwwrizxbrwm3qb6l4jzgujgmcetp4jaug7fqylbf3xcwqwzvbuid" nocase
    $s3 = "aoqinpopte2tsuovps6h3cwlk4nltbbirbjerzqw3k6ylo7ogrr3olyd" nocase
    $s4 = "Your Auth Code:" nocase

  condition:
    2 of ($s*)
}
