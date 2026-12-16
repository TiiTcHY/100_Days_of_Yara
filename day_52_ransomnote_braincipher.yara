rule ransomnote_braincipher
{
  meta:
    description = "Detects Brain Cipher ransomware ransom note (How To Restore Your Files.txt, [id].README.txt, [id].README_2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/braincipher"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Brain Cipher"

  strings:
    $s1 = "Welcome to Brain Cipher Ransomware!" nocase
    $s2 = "Welcome to BrainCipher!" nocase
    $s3 = "brain.support@cyberfear.com" nocase
    $s4 = "brain.decrypt@cyberfear.com" nocase
    $s5 = "mybmtbgd7aprdnw2ekxht5qap5daam2wch25coqerrq2zdioanob34ad.onion" nocase
    $s6 = "braincgksuixxkpkme7zlpkh7u47oryxx574d74ws4eal4t2mxyahbqd.onion" nocase
    $s7 = "Enter your encryption ID" nocase
    $s8 = "We can recover your systems within 4-6 hours" nocase

  condition:
    any of ($s1, $s2, $s3, $s4, $s5, $s6) or 2 of ($s7, $s8)
}
