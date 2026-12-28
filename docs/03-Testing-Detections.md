# Testing Sigma Rules

#### Using the Sigma cli I was able to double check my sigma rules were valid

### Sigma checks for Linux based rules:

<img width="1281" height="711" alt="image" src="https://github.com/user-attachments/assets/bfc25957-b236-4298-ac90-84692d99984b" />


### Sigma checks for Windows based rules: 

<img width="1285" height="626" alt="image" src="https://github.com/user-attachments/assets/0a08f654-3fb8-41cf-a7b9-35c269d9ea34" />


<img width="1195" height="787" alt="image" src="https://github.com/user-attachments/assets/2bb14ae4-533e-435d-be2f-bad8226df234" />


## What I got wrong and how I fixed it

3 errors showed up on the sigma check for the Windows based rules. 

The first error I tackled was very simple, I simply removed the 'date' field from [/rules/windows/whoami-execution.yml](../rules/windows/whoami-execution.yml)

The second error and 3rd error are the same is from [/rules/windows/LSASS-Memory-Access.yml](../rules/windows/LSASS-Memory-Access.yml) and [/rules/windows/Kerberoasting](../rules/windows/Kerberoasting.yml). The error says 'SigmaFalsePositivesError' which made me kind of confused at first, I eventually realized the error meant the false positives section of the rule wasn't written in a list format, it was just written as a regular key:value pair. I updated the rules on the repo to reflect the changes that pySigma suggested.
