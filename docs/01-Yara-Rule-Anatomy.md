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

