# AI Advisor and AI chat in the TUI

[Rakitra WAF documentation](../../README.md) › [Tutorials](../README.md) › [TUI tutorial](README.md)

A language model of a company that you choose can look at an event and give its opinion. It is off until an admin turns it on. It only gives advice, and it cannot change anything. The same topic for the [CLI](../cli/ai-advisor-and-chat.md) and the [web panel](../web/ai-advisor-and-chat.md).

> [!IMPORTANT]
> The Advisor and the chat send facts about requests to another company. Addresses, domains, names, and values are replaced first. That works by rules and can miss something, such as a name in a comment. Press `s` to see what would be sent before you ask.

## Turn it on

Press `7`, then Tab three times.

```text
─ Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Users   API tokens   Notifications  [AI Advisor]  Data and privacy   Configuration   Audit log
 A language model helps to decide whether a blocked request was an attack or a real visitor. It only gives
 advice, and it cannot change anything.

 ○ The Advisor is off
 Nothing is sent. Choose a company with e to turn it on.

   COMPANY        TRAINING WITH YOUR DATA
 > OpenAI         Not used, unless you agree to it at OpenAI
   Anthropic      Not used without your permission
   Google Cloud   Not used without your permission
   DeepSeek       Not ruled out. The terms for the API do not say, and the general privacy policy names training as

 Viewers ask   no
 Matched value sent, masked
 AI chat       only reads, 200 messages each day, 50 for one person

 [e] use this company, or change  [Enter] what it does with data  [t] test  [Tab] switch tab  [?] help
```

1. Select a company and press Enter to read what it does with your data. The text tells where the data goes, whether it is used for training, how long it is kept, and where. Esc closes it.

   ```text
   ┌ OpenAI ──────────────────────────────────────────────────────────────────────────────────────┐
   │ Goes to       api.openai.com                                                                 │
   │ Training      Not used, unless you agree to it at OpenAI                                     │
   │ Kept          Up to 30 days, to find abuse                                                   │
   │ Stored in     Not stated on that page                                                        │
   │                                                                                              │
   │ What OpenAI says, read on 2026-12-29. It can have changed, and your contract may say         │
   │ something else:                                                                              │
   │ https://developers.openai.com/api/docs/guides/your-data                                      │
   └──────────────────────────────────────────────────────────────────────────────────────────────┘
   [↑↓] scroll  [Esc] close
   ```

2. At that company, make a separate API key with a spending limit. For Google Cloud, make a service account with the role Vertex AI User, and download its JSON file.
3. Press `e`:

   ```text
   ┌ OpenAI ──────────────────────────────────────────────────────────────────┐
   │ Training: Not used, unless you agree to it at OpenAI. Kept: Up to 30     │
   │ days, to find abuse. Stored in: Not stated on that page.                 │
   │                                                                          │
   │ > API key                                                                │
   │   Model               < Another one, see below >                         │
   │   Another model       example-model                                      │
   │   Questions per day   100                                                │
   │   Viewers may ask     < No >                                             │
   │   Send matched value  < Yes >                                            │
   │   AI chat             < Yes >                                            │
   │   Chat messages       200                                                │
   │   Chat per person     50                                                 │
   │   Keep chats          30                                                 │
   │                                                                          │
   │ Make a separate one with a spending limit. It is never shown again.      │
   │ Empty keeps the present key.                                             │
   │                                                                          │
   └──────────────────────────────────────────────────────────────────────────┘
   [↑↓] move between fields  [←→] change choice  [Enter] next  [Esc] cancel
   ```

4. Paste the key in API key, and choose a Model with `←` and `→`.
5. Press Enter, read the change, and approve it. Turning it on weakens protection of data, because data leaves the server. That is why you type a word first.
6. Press `t` to test the connection. This sends one fixed sentence and none of your data.

DeepSeek does not rule out training with your data, stores it in China, and gives no end date. Check first whether your rules about personal data allow that.

| Field | Meaning |
|---|---|
| API key | From the company. Never shown again. Empty keeps the present key |
| Key file | Google Cloud only. The path of the JSON file of the service account |
| Model | `(not tested)` means that nobody measured how good its answers are here |
| Another model | A name that is not in the list |
| Region | Google Cloud only. Such as `europe-west4`. Your data is processed there |
| Project | Google Cloud only. Empty means the project of the key |
| Questions per day | For everyone together, so that the costs stay under control |
| Viewers may ask | Otherwise only Operators and Admins ask. Everyone only gets answers about what they may see |
| Send matched value | What a rule found, without passwords, email addresses, card numbers, and the like. If this is off, answers are less certain |
| AI chat | Whether people may ask in their own words |
| Chat messages | For everyone together, each day |
| Chat per person | Messages of one person, each day |
| Keep chats | Number of days |

| Key | What it does |
|---|---|
| Enter | Shows what the selected company does with data |
| `e` | Uses this company, or changes the settings |
| `t` | Tests the connection |
| `d` | Turns the Advisor off |

Only `deepseek-flash` was measured. Read the [results](../../development/testing.md#ai-advisor) before you trust an answer.

## Ask about an event

Open an [event](events.md#open-an-event) and press `i`. Nothing is sent yet.

1. Press `s` to see what would be sent. The top part is the text for the company. The part `Who is who` shows which name stands for what. It is only for you and is never sent.
2. Press `i` to ask. After some seconds you see the answer.
3. Read the reasons. Each one names the facts that it is based on, so you can check them.
4. The steps at the end have a number and a key. Press it to open the right place. You still decide and approve everything yourself.

| Key | What it does |
|---|---|
| `i` | Asks, or asks again |
| `s` | Shows what is sent, or what was sent |
| `x` | Stops while the model is thinking |
| `e` | Lets the request through |
| `a` | Marks it as an attack |
| `b` | Blocks the address. For a rule: starts to block |
| `m` | Opens Blocked by mistake? |
| `t` | Opens the rule, so that you can try it |
| `1` to `5` | Opens a step of the answer |
| `y`, `n` | Says that the answer helped, or did not. This stays on your server |

Which keys you see depends on the question. If a colleague asked the same before and nothing changed, you see that answer at once, with their name and the time. It does not count as a new question.

## Ask what to do first

Press `i` on [Home](getting-started.md#the-home-screen) or on [Security check](security-check-and-cluster.md#security-check). The Advisor looks at the security check, possible mistakes, and rules that can start to block. It says what matters most, in at most five steps. Press the number of a step to open it.

## Ask if a rule can start to block

Press `i` on [Ready to block?](replay-and-readiness.md#ready-to-block). The answer says whether real visitors would be stopped. The numbers on that screen stay leading: do not start to block before the state is `✓ Safe to start`.

## AI chat

Press `3`, and Tab five times.

```text
─ Activity ─────────────────────────────────────────────────────────────────────────────────────────────────────────
  Events   Incidents   Blocked by mistake?   Exceptions   Statistics  [AI chat]
 Ask in your own words what happened. It looks things up and explains them. It cannot change anything.

 ○ The AI chat is off
 An admin can turn it on under Settings, AI Advisor.

 You have no conversations.

 [n] new  [Enter] open  [d] delete  [/] search  [Tab] switch tab  [?] help
```

Here the chat is still off. When it is on, the list shows your conversations:

| Column | Meaning |
|---|---|
| LAST | Time of the last message |
| ABOUT | Your first question |
| MESSAGES | How many messages it has |
| STATE | Whether you can go on |

| Key | What it does |
|---|---|
| `n` | Starts a new conversation |
| Enter | Opens the selected one |
| `d` | Deletes it from this server. The company may keep what it received |
| `/` | Searches the list |

Ask something:

1. Press `n`.
2. Type a question, such as `What did 203.0.113.9 try?`
3. Press Tab to see what would be sent of your text. Close the window with Esc.
4. Press Enter to send it.
5. The model looks things up on this server and answers. `Looked at:` says what it used. Check the facts that it names.
6. Press `i` to ask the next question.

| Key in a conversation | What it does |
|---|---|
| `i` | Starts to write |
| Enter | Sends the text |
| Tab | While you write: shows what would be sent |
| Esc | Stops writing. Pressed again, it goes back to the list |
| `s` | Shows everything that was sent |
| `x` | Stops an answer |
| `↑` `↓` | Scrolls |

Good questions are `Which attacks were not blocked this week?` and `Is there something I should fix first?` You can also start from an [incident](incidents.md#open-an-incident) with `i`.

The model sees only what your account may see. Nobody else can read your conversations, not even an admin. You can go on with one for 24 hours, up to 30 messages. It is deleted after 30 days, or after the number in Keep chats. If a conversation used something that you may no longer see, you can only delete it.

Do not write personal data, such as the name of a customer. It is not always recognized. No model has been tested with the chat yet.

---

Previous: [Replay and readiness in the TUI](replay-and-readiness.md) · Next: [Users, tokens, and audit in the TUI](users-tokens-and-audit.md)
