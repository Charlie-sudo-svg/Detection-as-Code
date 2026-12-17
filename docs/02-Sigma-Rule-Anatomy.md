# Sigma Rules

Sigma rules are used to describe detection rules that can be used for log analysis and different SIEM platforms. The idea is to aggregate detection engineering into one language that can be used with multiple log analysis platforms or SIEM's.

Using Sigma, someone could define and detect suspicious or unauthorized events on a given system by using log data generated on that system. It can also be used to for analysts to share detection rules across organizations or industries because the rules are cross functional and allow analysts to convert them into their SIEM and log analysis tools format.

An example Sigma rule is written down below:

```
title: A Title
id: 545a5da6-f103-4919-a519-e9aec1026ee4
related:
    - id: 6c82cf5c-090d-4d57-9188-533577631108
      type: similar
status: test
description: a very good information string that need to be written
references:
    - https://123.456
    - https://789.963
author: SomeOne
date: 2017-05-09
modified: 2023-04-14
tags:
    - attack.defense-evasion
    - attack.t1211
    - attack.t1562.001
logsource:
    product: windows
    service: application
detection:
    selection:
        Provider_Name: 'Application Error'
    condition: selection
falsepositives:
    - a string
level: high
```

Lets break this rule down, line by line. Although this is much longer than the Yara rule in 01-Yara-Rule-Anatomy.md, don't fear.

We start off with a title, usually the name you give the rule. Next, the ID is just a randomly generated 128-bit UUID, this makes the rule unique with this ID.

The related section is pretty self-explanatory, with anything under it being related to the rule thats being written. This could be anything from another rule, to a MITRE ATT&CK technique, or just an article about a certain attack that relates to the rule.

The status is an important one, as this defines whether a rule should be used in production or not. The most common statuses are ****stable, test, experimental, deprecated, and unsupported.****

Most of these are self-explanatory like the date, tags, references, etc. The real important information, the actual logic is near the bottom of the rule. The logsource describes what OS and what logs are being used against this rule. For example, Windows logs have a different format than Linux logs. 

The actual detection section provides alot more and would be better shown off using this rule below:

```
title: PowerShell Launched With an Encoded Command
id: 7f3c9a2e-4b1d-4e8a-9c6f-2d5b8e1a0f47
status: experimental
description: |
  Detects powershell.exe or pwsh.exe started with the -EncodedCommand parameter
  (or one of its short forms). Attackers Base64-encode PowerShell commands to hide
  what they are running from casual review and from simple keyword matching.
references:
  - https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe
author: Your Name
date: 2026-12-17
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense-evasion
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  # Part 1: the process is PowerShell (Windows PowerShell or PowerShell 7).
  # The two list items are ORed, so a renamed copy is still caught by OriginalFileName.
  selection_img:
    - Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  # Part 2: the command line uses -EncodedCommand or one of its short forms.
  # Values in this list are ORed. The spaces stop matches on other words,
  # e.g. ' -encode' matches -EncodedCommand but not -Encoding.
  selection_cli:
    CommandLine|contains:
      - ' -e '
      - ' -en '
      - ' -enc '
      - ' -ec '
      - ' -encode'
  # Both parts must be true (AND).
  condition: all of selection_*
falsepositives:
  - Admin scripts or software deployment / RMM tools (e.g. SCCM, Intune, MDM agents) that pass encoded commands
level: medium
```


To break this rule down fully lets start at "selection_img", here the rule defines that the logs we are going to be searching for use the powershell.exe image.
Then, the rule says that in the CommandLine section of the log, it has to contain any of the common indicators that show an encoded command was used.


