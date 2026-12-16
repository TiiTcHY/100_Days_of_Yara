rule ransomnote_cyberex
{
  meta:
    description = "Detects Cyberex ransomware ransom note (README.LOCKEDBYCR.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cyberex"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Cyberex"

  strings:
    $s1 = "p6lm43x2ntdgx5ixdqfmhrniz7rxv7xtiudbyicwcpir6oeig7jhrfyd" nocase
    $s2 = "wun2vkbns2ypyxfe7wffycdgbxsym564eamfk27py3pesqxikqpqfoyd" nocase
    $s3 = "Valuble Data has been copyed to OUR Servers" nocase

  condition:
    any of them
}
