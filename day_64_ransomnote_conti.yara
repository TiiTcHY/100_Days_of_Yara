rule ransomnote_conti
{
  meta:
    description = "Detects Conti ransomware ransom note (conti1.txt - conti4.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/conti"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Conti"

  strings:
    $s1 = "currently encrypted by CONTI" nocase
    $s3 = "contirec7nchr45rx6ympez5rjldibnqzh7lsa56lvjvaeywhvoj3wad" nocase
    $s4 = "contirecovery" nocase
    $s5 = "m232fdxbfmbrcehbrj5iayknxnggf6niqfj6x4iedrgtab4qupzjlaid" nocase

  condition:
    any of them
}
