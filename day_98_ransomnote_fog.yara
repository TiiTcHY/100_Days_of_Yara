rule ransomnote_fog
{
  meta:
    description = "Detects Fog ransomware ransom note (readme.txt, readme2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/fog"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Fog"

  strings:
    $s1 = "We call ourselves Fog and we take responsibility for this incident" nocase
    $s2 = "xql562evsy7njcsngacphc2erzjfecwotdkobn3m4uxu2gtqh26newid.onion" nocase
    $s3 = "xbkv2qey6u3gd3qxcojynrt4h5sgrhkar6whuo74wo63hijnn677jnyd.onion" nocase

  condition:
    any of them
}
