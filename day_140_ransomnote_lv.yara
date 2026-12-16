rule ransomnote_lv
{
  meta:
    description = "Detects LV ransomware ransom note (lv.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/lv"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "LV"

  strings:
    $s1 = "=== Welcome to LV ===" nocase
    $s2 = "rbvuetuneohce3ouxjlbxtimyyxokb4btncxjbo44fbgxqy7tskinwad" nocase
    $s3 = "l55ysq5qjpin2vq23ul3gc3h62vp4wvenl7ov6fcn65vir7kc7gb5fyd" nocase
    $s4 = "It doesn't metter for us whether you cooperate with us or not" nocase
    $s5 = "How to get access to our website?" nocase

  condition:
    any of ($s1, $s2, $s3) or ($s4 and $s5)
}
