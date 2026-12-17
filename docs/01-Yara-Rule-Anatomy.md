# Yara Rules

Yara is a powerful pattern matching tool that many security departments use to identify and classify malware, files, and different IOCs. So what does a Yara rule
actually look like?

## Yara Rule Anatomy

There are several important parts of a Yara rule that define conditions that make it possible to match a certain pattern.

```
rule my_cool_rule {
      meta:
           author: Charles Paley
           description: Just a test rule, doesnt do alot...
           hash: ""

      strings:
          $string1 = "hello"
          $string2 = "this is a"
          $string3 = "test"

      condition:
          all of them
}
```

Lets break this rule down, line by line.

Every rule in Yara starts with "rule" followed by the name of the rule. An important thing to mention here is that the name of the rule can't be a digit
or exceed 128 characters.

Next is the metadata section. This section defines the actual rule we wrote. In this rule, we have the author, the description of what the rule actually does, and if needed a hash can go here as well.

The strings section is the actual meat and bones of the rule. Here we define variables using the "$" symbol and the string is what we want the rule to match against.

The last section in this example rule is the condition. In this rule, the condition is "all of them" meaning that if all 3 strings match, the rule will fire. Other conditions for Yara include "none of them", "any of them", $string1 or $string2, #string1 > 5, etc. 


Below, I'll break down an example from a rule taken from https://support.phishingtackle.com/

```
rule Example_Five
{

strings:
$Quarantine_Message1 = "install"
$Quarantine_Message2 = "upload"
$Prevent_Quarantine = "meeting"

condition:
($Quarantine_Message1 or $Quarantine_Message2) and not $Prevent_Quarantine
}
```

In this rule, there is no metadata which is okay because the rules logic still works in practice. With that being said, it is a best practice to include an author, description, and any other vital information in the meta.

There are three strings in this example, "install", "upload", and "meeting". The important part of the rule comes down to the conditions. In this example, this rule will only fire off if the string "install" or "upload" is matched in the file ****and**** if the string "meeting" isn't matched in the file.

