rule ransomnote_cloak
{
  meta:
    description = "Detects Cloak ransomware ransom note (readme_for_unlock.txt and dated variants)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cloak"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Cloak"

  strings:
    $a1 = "47h4pwve4scndaneljfnxdhzoulgsyfzbgayyonbwztfz74gsdprz5qd" nocase
    $a2 = "7puvv4qtcrigzbxshqibkpibzbmrs6thb7s6uf3tisqfp3t2ddpp66id" nocase
    $a3 = "6mw4yczxeqoiq7rgwnpi75qxsjd5jykuutpatflybodwlckoarhfdlid" nocase
    $a4 = "MikLYmAklY555@cock.li" nocase

  condition:
    any of ($a*)
}
