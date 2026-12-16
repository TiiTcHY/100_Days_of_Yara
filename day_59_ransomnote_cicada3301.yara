rule ransomnote_cicada3301
{
  meta:
    description = "Detects Cicada3301 ransomware ransom note (RECOVER-<id>-DATA.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cicada3301"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Cicada3301"

  strings:
    $s1 = "Welcome to Cicada3301" nocase
    $s2 = "cicadapkh4vg2qh4qcoelszhftota5cdcgrwbjcesdyiwjwmsfzgobid" nocase
    $s3 = "cicadabv7vicyvgz5khl7v2x5yygcgow7ryy6yppwmxii4eoobdaztqd" nocase
    $s4 = "purchasing a special data recovery program from us" nocase

  condition:
    2 of ($s*)
}
