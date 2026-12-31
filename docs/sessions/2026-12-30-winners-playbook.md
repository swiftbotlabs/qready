# Session notes: "The Winners' Playbook: Building a Business That Matters" (Superteam Vietnam live broadcast, 2026-12-30)

Speakers: the founders of LP Agent, Yodl Pay, Paymoji and Motion, with Superteam Vietnam's country lead. X shows the
broadcast under the title "Raising from Your Community: How Onchain Equity Rounds Work" (x.com/i/broadcasts/2ybyakozapOVaP).
We joined live at 13:05 UTC with the sound off and kept seven frames up to 14:14 UTC. On 31 December we went through the
replay with a machine transcript. The points below are our paraphrase; the times are positions in the replay. Names of
products are written as we understood them.

## What we took from it
- **Ask the people who use it (from 34:30, the LP Agent founder).** Most of the feedback his team got came from people
  who never used the product. He listens to users who pay, and to builders in the same category.
- **A developer tool without an audience (from 72:20, a question from the chat, answered by a Motion founder).** Pick a
  very small group, go to where they already work, know their problem better than anyone, and be much better at that one
  thing.
- **A two-minute demo (from about 66:30).** Judges remember the thing working and the problem behind it. Technical depth
  can be read later in the repository, so cut it first.
- **The closing request (88:30).** Take one idea from tonight, try it, and bring back what you learned.

## The idea we tried: say the one thing first
For qready, the person who can use a finding is the maintainer of the program, and the place they work is one line in
their own code. Our full report for one program (the Axelar gateway) is 83 lines long. The line to change
is in there, below the evidence.

`qready scan <program id> --source auto --brief` (0.3.1, 31 December) prints 17 lines for the same program: what is
exposed, the file and line to change, whether that source matches the deployed bytes, the first step, and where to tell
us a line is wrong. The full report stays the default and still holds the evidence. Tests: `tests/test_brief.py`,
including two that stop the short view from looking cleaner than the full one (source that is not proven to match, and a
precompile id that is only listed).

## What this does not show yet
No maintainer has used the short view. Between 26 and 29 December we mailed seven teams whose programs we scanned and asked whether we read
their code right. Until someone answers, `--brief` is our guess at what they need.
