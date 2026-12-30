#!/usr/bin/python3 -I
"""Turn-ending shape check. Driven by turn-ending-check.sh; see that file's
header for the contract and why this exists. Tests: turn-ending-check.test.sh.

Never raises out of main(): the wrapper exits 0 regardless, but a traceback on
stderr in every session would be its own kind of breakage.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HEADER = "## ▶ Your call"

# Shape (c). Added 2026-10-10 at the owner's request: two shapes that are both
# asks quietly pressure a turn into inventing one, and a turn that genuinely
# needs nothing is a legitimate ending. "Nothing is needed from you" is also
# worth making scannable - otherwise the human still reads the whole message to
# discover there is no action, which is the complaint this hook exists to fix.
#
# It is OPTIONAL. A plain message with no ask and no header passes either way;
# the header just makes the no-action case explicit. But it is a CLAIM about the
# message, so a message that contradicts it is flagged - without that, shape (c)
# would be a one-line way to silence the hook.
NO_ACTION_HEADER = "## ▶ No action needed"

# Shape (d). Added 2026-10-11: "No action needed" reads as "done", which is false
# while a harness-tracked background task (Agent, Bash run_in_background,
# Monitor, Workflow) is still running. Same strictness as (c): optional, last,
# one bolded line, and a claim that is checked. Backed by the Stop payload's
# background_tasks array, whose entries are {id, type: subagent|shell, status,
# description, ...} (live spike 2026-10-11).
WAITING_HEADER = "## ▶ Waiting for background task"
# Shape (e), the Parked ending (park plan Step 5): `/park` (idle) ends the process, so the closing message
# says the chat is parked and how it wakes. Same strictness as (c)/(d), and the claim is checked: a background
# task still running makes "parked" false (the park would kill it).
PARKED_HEADER = "## ▶ Parked"
# Status headers share the declaration-"?" check, the body-only scan and the
# contradiction path. (header, credited label, "?"-in-declaration label)
STATUS_HEADERS = (
    (NO_ACTION_HEADER, "compliant-no-action", "no-action-asks"),
    (WAITING_HEADER, "compliant-waiting", "waiting-asks"),
    (PARKED_HEADER, "compliant-parked", "parked-asks"),
)
# Statuses that mean a task is over. Anything else, including a missing status,
# counts as in flight: a false "waiting" nudge is cheaper than a missed one.
FINISHED_STATUSES = {"completed", "complete", "done", "failed", "error",
                     "cancelled", "canceled", "killed", "stopped", "exited",
                     "finished", "success", "succeeded", "timeout", "timed_out"}

# The deterministic pre-filter. A turn whose text matches none of these is not
# waiting on anyone and never reaches the classifier.
#
# Kept deliberately broad, because the two errors are not symmetric: a false
# candidate costs one cheap LLM call and is then usually cleared by the
# classifier, whereas a MISS means no call, no verdict, and a check that
# silently did nothing - the exact bug this hook exists to fix. So phrases are
# added here freely and never pruned for being "too common".
#
# The second group has no question mark in it at all. Added 2026-10-10 after
# probing the live classifier: "Before I push, I would want you to look over the
# diff..." sailed through as prefilter-clear. An ask phrased as a statement is
# the common case for anything the human must DO rather than decide.
ASK_PHRASES = (
    # asking for a decision
    "want me to", "should i", "shall i", "would you like", "do you want",
    "let me know", "your call", "up to you", "which would you", "prefer",
    "confirm", "approve", "sign off", "tell me", "say the word",
    "waiting on you", "need you to", "needs you to", "over to you",
    # asking the human to act, phrased as a statement
    "want you to", "need your", "needs your", "you need to", "you will need to",
    "you'll need to", "look over", "take a look", "have a look",
    "ready for review", "ready for you", "waiting for you", "waiting on your",
    "before i push", "before i proceed", "before i deploy", "before i continue",
    "once you", "when you get", "whenever you get", "if you can",
    "left to you", "for you to", "leave it to you", "your decision",
    # a command the human has to run themselves (root-only installs, 2026-10-12)
    # an offer that hides a human step, found in the week-one review (2026-10-18)
    "if you want", "run it yourself", "run yourself",
    "as root", "run these", "run the following", "run the install",
    "run the commands", "sudo ",
)
NONCE_RE = re.compile(r"\bconfirm\s+[0-9a-f]{6,}\b", re.I)
FENCE_RE = re.compile(r"```.*?```", re.S)
# A "simple" verdict is downgraded to complex when the human plainly has to go
# read or run something first. The live classifier called "Review the diff in
# payment_processor.py" simple (2026-10-10): the answer really is yes/no, but
# AskUserQuestion would put that choice in front of someone who has not seen the
# diff. Belt and braces with the prompt above, because a wrong kind produces an
# instruction that sends the agent to the wrong shape.
#
# Two regexes, deliberately different in breadth. The asymmetry matters: forcing
# complex when it was simple costs the human a header instead of a tap, while
# leaving it simple when it was complex hands them an unanswerable choice. So the
# ask - a single line the classifier wrote about the ask itself - is matched
# broadly, whereas the whole message is matched only on phrases that cannot mean
# anything else. Matching bare words like "diff" against the whole message would
# force complex on almost every turn in this repo and make shape (a) unreachable.
COMPLEX_ASK_RE = re.compile(
    r"\b(diff|review|reviewing|look over|looking over|take a look|inspect|"
    r"nonce|credential|secret|password|token|log in|sign in|paste|screenshot|"
    r"design|mockup|walk through|root|sudo|install commands?|run these|"
    r"run the commands?)\b", re.I)
COMPLEX_MESSAGE_RE = re.compile(
    r"(look over the |looking over the |review the |take a look at the |"
    r"ready for review|you need to run|you'll need to run|you will need to run|"
    r"needs? your (?:approval|sign-?off|credential|password|token)|"
    r"run (?:this|the following) (?:as |command|yourself)|"
    r"run (?:these|the (?:install )?commands?)\b|as root\b|root-only|\bsudo\b)", re.I)
# A fenced block whose lines start with a shell command, in a message that tells
# the human to run it. Deterministic, because a classifier called a six-line
# `cp`/`systemctl` handover "simple" (2026-10-12). Matched on the UNstripped
# text: strip_code removes exactly the block this rule needs to see.
FENCED_COMMAND_RE = re.compile(
    r"```[^\n]*\n(?:[^\n]*\n)*?\s*(?:cp|mv|systemctl|sudo|chmod|chown|jj|bash|curl)\s",
    re.I)
RUN_DIRECTIVE_RE = re.compile(
    r"\b(?:run|execute|paste) (?:these|the following|the commands?|this|it)\b|"
    r"\bas root\b|\bsudo\b", re.I)
INLINE_CODE_RE = re.compile(r"`[^`]*`")

STUB_VERDICTS = {
    "simple": {"waiting_on_human": True, "kind": "simple", "ask": "stubbed simple ask"},
    "complex": {"waiting_on_human": True, "kind": "complex", "ask": "stubbed complex ask"},
    "none": {"waiting_on_human": False, "kind": "simple", "ask": ""},
}

CLASSIFIER_SYSTEM_PROMPT = """You read the final message an AI coding agent sent \
to its human owner at the end of a work session, and decide whether that message \
leaves the owner with something to answer or do.

waiting_on_human = true when the message asks the owner a question, offers a \
choice, requests approval or a credential, or says it is blocked until the owner \
acts. It is true even when the ask is a single clause buried in the middle of a \
long status report - that is exactly the case this check exists to catch.

waiting_on_human = false when the message only reports what was done, explains \
something, or states a conclusion. A rhetorical question the message answers \
itself ("So why did it fail? Because ...") is NOT an ask. A question inside quoted \
code, a commit message, or a log excerpt is NOT an ask. A sentence saying nothing \
is blocked and the owner need not act is NOT an ask.
Laying out options and then stating which one the agent itself is taking ("I could \
wait for the queued run or change the guard myself; I am waiting for the run") is \
NOT an ask: the agent decided, and nothing is left for the owner to pick. It is an \
ask only when the owner is invited to choose or approve.
These are also NOT asks (the false positives of the first 3 days in block mode):
- An optional offer the owner can ignore ("say so and I will book it", "ask me to \
re-check whenever you like", "I can also tick those off if you want") in a message \
that otherwise states nothing is needed.
- A follow-up the agent or a schedule will do later, or a decision explicitly \
deferred to a future date ("the next decision is yours whenever you enable it", \
"due on or after 2026-10-25").
- Text inside [task-progress] / [task-outcome] marker lines (next=, state=, note=): \
machine bookkeeping for the launcher, not a message to the owner.
- A background run the agent is waiting on ("the suite has not finished, I will \
commit when it passes"): the agent is the one acting.
- A closing line that says nothing is pending, blocking or needed ("Everything is \
merged", "This is an explanation only", "Nothing is blocking"), even when the body \
above mentions an optional check, a test the owner may run later, or something to \
"consider". The closing line is the agent's own verdict: when it says nothing is \
needed and no body sentence makes progress depend on the owner, it is NOT an ask. \
Do not invent an ask from a "whenever convenient", "if you want" or "tell me if" \
sentence.
- A "[Your call]" ending that already gives one bold line with the exact thing to do \
(run these commands as root and paste the output): that is the compliant shape, \
not a hidden ask.

kind = "simple" when the owner could answer by picking from a few options with no \
new context: yes/no, "continue to the next step?", "deploy to beta now?", "which \
of these two names?".
kind = "complex" when the owner must read or do something before they can answer: \
review a diff or a design, type a confirmation nonce, run a command themselves, \
decide between approaches that need explaining, or supply a secret. Reviewing a \
diff, a file, a design or a plan is ALWAYS complex, even when the owner's eventual \
answer is only yes or no - they cannot give that answer without reading first.

ask = the single most important thing the owner has to answer or do, in one short \
line, in your own words. Empty string when waiting_on_human is false.

Return ONLY a JSON object: {"waiting_on_human": true|false, "kind": "simple"|"complex", "ask": "<one line>"}"""


def strip_code(text):
    """Text with fenced blocks and inline code removed.

    A "?" or an ask-shaped phrase inside a grep pattern, a commit message or a
    pasted log is not a question to the human, and treating it as one is the
    noisiest false positive available.
    """
    return INLINE_CODE_RE.sub(" ", FENCE_RE.sub(" ", text))


OPTION_LINE_RE = re.compile(r"<option>\s*\S[^\n]*?</option>")


def has_options_block(text):
    """True when the message ends with a 2-4 line <options> block outside a code fence.

    Happy's web client renders it as tap-to-send buttons. Only fences are stripped
    (not inline code): option text may legitimately contain backticks.
    """
    lines = FENCE_RE.sub(" ", text).rstrip().split("\n")
    if not lines or lines[-1].strip() != "</options>":
        return False
    opts = 0
    for line in reversed(lines[:-1]):
        line = line.strip()
        if line == "<options>":
            return 2 <= opts <= 4
        if not (line.startswith("<option>") and OPTION_LINE_RE.fullmatch(line)):
            return False
        opts += 1
    return False


# The final assistant run is a few KB; a bounded read keeps a long session's Stop check as cheap
# as a short one. A run longer than the window is cut at its start, which only ever hides older
# tool names, never the last ones.
TAIL_BYTES = 262144


def _tail_rows(transcript_path):
    """Parsed JSONL rows from the last TAIL_BYTES of the transcript. A partial first
    line (the window cut it) fails to parse and is skipped."""
    with open(transcript_path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - TAIL_BYTES))
        data = fh.read().decode("utf-8", errors="replace")
    rows = []
    for line in data.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def final_assistant_tools(transcript_path):
    """Tool names used in the last contiguous run of assistant rows.

    One turn spans several assistant rows, so "the last message" is the run
    after the last user row - not the last row. last_assistant_message is text
    only, so this is the only way to see that a turn called AskUserQuestion.
    """
    if not transcript_path or not os.path.isfile(transcript_path):
        return []
    try:
        rows = _tail_rows(transcript_path)
    except OSError:
        return []
    tools = []
    for row in reversed(rows):
        rtype = row.get("type")
        if rtype == "assistant":
            content = (row.get("message") or {}).get("content") or []
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        tools.append(block.get("name") or "")
        elif rtype == "user":
            break
    return tools


def final_assistant_text(transcript_path):
    """Concatenated text of the final assistant run - the fallback for a payload
    that arrived without last_assistant_message."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return ""
    try:
        with open(transcript_path, "r", encoding="utf-8", errors="replace") as fh:
            rows = [json.loads(l) for l in fh if l.strip()]
    except (OSError, ValueError):
        return ""
    chunks = []
    for row in reversed(rows):
        if row.get("type") == "assistant":
            content = (row.get("message") or {}).get("content") or []
            if isinstance(content, list):
                for block in reversed(content):
                    if isinstance(block, dict) and block.get("type") == "text":
                        chunks.append(block.get("text") or "")
        elif row.get("type") == "user":
            break
    return "\n".join(reversed(chunks))


def is_compliant_header(text, header=HEADER):
    """True when the message ends with `header`, a bolded line of one to three
    lines, and nothing else.

    Trailing prose after it is specifically NOT compliant: "last thing in the
    message" is the whole point, and an ask followed by two more paragraphs is
    the shape being fixed. Shared by shapes (b) and (c), which have the same
    shape and the same reason for being strict about "last".
    """
    idx = text.rfind(header)
    if idx == -1:
        return False
    tail = text[idx + len(header):].strip()
    if not tail:
        return False
    lines = [l for l in tail.splitlines() if l.strip()]
    if not (1 <= len(lines) <= 3):
        return False
    joined = " ".join(l.strip() for l in lines)
    return joined.startswith("**") and joined.endswith("**")


def tasks_in_flight(payload):
    """Number of background tasks that are still running. Tolerant of a missing,
    non-list or oddly shaped field - this must never raise."""
    tasks = payload.get("background_tasks")
    if not isinstance(tasks, list):
        return 0
    count = 0
    for task in tasks:
        if isinstance(task, dict):
            status = str(task.get("status") or "").strip().lower()
            if status in FINISHED_STATUSES:
                continue
        count += 1
    return count


LAUNCHER_ENV_KEYS = ("CLAUDE_SESSION_NAME", "CLAUDE_SESSION_MODE", "CLAUDE_LAUNCHER_PORT")


def launcher_env(session_id):
    """The launcher vars from the process env, else from the launcher's uuid-keyed env file.
    Web-UI-driven turns (formerly CloudCLI) may run claude without the launcher env, and hooks never see $CLAUDE_ENV_FILE
    exports (claude-launcher/session-env-file.mjs). Fails open ({} for unreadable files)."""
    env = {k: os.environ[k] for k in LAUNCHER_ENV_KEYS if os.environ.get(k, "").strip()}
    if env.get("CLAUDE_SESSION_NAME") or not re.fullmatch(r"[A-Za-z0-9-]{1,64}", str(session_id or "")):
        return env
    path = os.path.join(os.environ.get("LAUNCHER_SESSION_ENV_DIR")
                        or os.path.expanduser("~/.claude/session-env"), session_id + ".env")
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                m = re.match(r"\s*export\s+([A-Z_]+)='([^']*)'\s*$", line)
                if m and m.group(1) in LAUNCHER_ENV_KEYS:
                    env.setdefault(m.group(1), m.group(2))
    except OSError:
        pass
    return env


# Dev suggestion #3185: a `## ▶ Your call` that hands the owner a root command skips the passkey path.
ROOT_HANDOFF_RE = re.compile(
    r"(?<!\bno )(?<!without )\bsudo\b|\bas (?:the )?root\b|\bas root user\b|(?:^|[\s`'\"])/(?:etc|usr/local|var/lib/root-exec|root)/",
    re.IGNORECASE)
APPROVE_LINK_RE = re.compile(r"settings-apply\.[\w.-]+/root/[\w-]+")
ROOT_HANDOFF_FIX = (
    "The ask hands the owner a root command to run by hand. File it for passkey approval instead: "
    "submit it to your approval queue with the command and the reason, relay the approve link in the bold line, wait "
    "for the approval in a background task, and end with the approve link. "
    "If the route is unreachable, say so and this check lets the ending through."
)


def launcher_reachable(env):
    """Fast probe: any HTTP answer from the launcher counts. Fails closed (False) so an unreachable route never blocks.
    Off unless TURN_CHECK_LAUNCHER is set (plugin mode has no launcher)."""
    if not os.environ.get("TURN_CHECK_LAUNCHER"):
        return False
    port = env.get("CLAUDE_LAUNCHER_PORT", "").strip()
    if not port.isdigit():
        return False
    try:
        urllib.request.urlopen("http://127.0.0.1:%s/" % port, timeout=1).close()
        return True
    except urllib.error.HTTPError:
        return True
    except Exception:  # noqa: BLE001
        return False


def windmill_request_pending(env):
    """True when this launcher session has an unsettled Windmill queue request. Fails open (False).
    Off unless TURN_CHECK_LAUNCHER is set (plugin mode has no launcher)."""
    if not os.environ.get("TURN_CHECK_LAUNCHER"):
        return False
    session = env.get("CLAUDE_SESSION_NAME", "").strip()
    port = env.get("CLAUDE_LAUNCHER_PORT", "").strip()
    if not session or not port.isdigit():
        return False
    try:
        url = "http://127.0.0.1:%s/windmill-queue?session=%s" % (port, urllib.parse.quote(session))
        with urllib.request.urlopen(url, timeout=2) as resp:
            reqs = json.load(resp).get("requests") or []
        return any(isinstance(r, dict) and r.get("status") != "settled" for r in reqs)
    except Exception:  # noqa: BLE001 - an unreachable launcher must never block a turn
        return False


def classify(text, stub, url, model, timeout, api_key):
    """(verdict_dict, classifier_label). Raises on failure; the caller fails open."""
    if stub:
        if stub == "fail":
            raise RuntimeError("stubbed classifier failure")
        if stub in STUB_VERDICTS:
            return STUB_VERDICTS[stub], "classifier-stub-" + stub
        raise RuntimeError("unknown stub %r" % stub)

    body = json.dumps({
        "model": model,
        "temperature": 0,
        "max_tokens": 160,
        "response_format": {"type": "json_object"},
        "metadata": {"tags": ["turn-ending-check"]},
        "messages": [
            {"role": "system", "content": CLASSIFIER_SYSTEM_PROMPT},
            {"role": "user", "content": "Final message:\n" + text[:6000]},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + (api_key or ""),
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    content = (data.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    match = re.search(r"\{.*\}", content, re.S)
    if not match:
        raise RuntimeError("unparseable classifier output")
    parsed = json.loads(match.group(0))
    if not isinstance(parsed.get("waiting_on_human"), bool):
        raise RuntimeError("no boolean waiting_on_human")
    if parsed.get("kind") not in ("simple", "complex"):
        parsed["kind"] = "complex"
    return parsed, "litellm"


def read_api_key():
    """Judge LLM key from the env, or the optional ~/.rule-toolkit/judge.env file."""
    key = os.environ.get("LITELLM_API_KEY")
    if key:
        return key
    try:
        with open(os.path.expanduser("~/.rule-toolkit/judge.env"), "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("LITELLM_MASTER_KEY="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def log_verdict(state_dir, record):
    """Best-effort. A log that cannot be written must never change the verdict."""
    try:
        os.makedirs(state_dir, exist_ok=True)
        path = os.path.join(state_dir, "log.jsonl")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    except (OSError, ValueError):
        pass


def write_stop_judge_pending(env, payload, text, transcript, idle_classifier=None):
    """Hand a passing stop to the launcher's stop-judge sweep (shadow judge, never blocks).

    Default: a `## ▶ Your call` ask. With idle_classifier: a no-ask stop (source 'idle'; the sweep applies the
    quiet window). Skips slice-* sessions. Best-effort: any failure is swallowed.
    Off unless TURN_CHECK_STOP_JUDGE is set (plugin mode: no launcher sweep reads the queue).
    """
    if not os.environ.get("TURN_CHECK_STOP_JUDGE"):
        return
    try:
        name = (env.get("CLAUDE_SESSION_NAME") or payload.get("session_id") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", name) or name.startswith("slice-"):
            return
        pending = os.environ.get("STOP_JUDGE_PENDING_DIR") or os.path.join(
            os.path.expanduser("~"), ".claude", "state", "stop-judge", "pending")
        if idle_classifier:
            lines = [l.replace("**", "").strip() for l in strip_code(text).splitlines() if l.strip() and not l.lstrip().startswith("##")]
            ask = (lines[-1] if lines else "")[:300]
        else:
            idx = text.rfind(HEADER)
            ask = " ".join(text[idx + len(HEADER):].replace("**", "").split())
        try:
            size = os.path.getsize(transcript) if transcript else 0
        except OSError:
            size = 0
        ts = int(time.time() * 1000)
        os.makedirs(pending, exist_ok=True)
        final = os.path.join(pending, "%s-%d.json" % (name, ts))
        with open(final + ".tmp", "w", encoding="utf-8") as fh:
            json.dump({"source": "idle" if idle_classifier else "interactive-ask", "sessionName": name,
                       **({"classifier": idle_classifier} if idle_classifier else {}),
                       "sessionId": payload.get("session_id") or "", "transcriptPath": transcript,
                       "transcriptSize": size, "ask": ask, "tail": strip_code(text).strip()[-300:],
                       "ts": ts}, fh)
        os.replace(final + ".tmp", final)
    except Exception:  # noqa: BLE001 - the judge is optional; the verdict is already logged
        pass


def queue_autonomous_stop(env, payload):
    """Autonomous (self-terminating) sessions are never blocked or warned, but a compliant `## ▶ Your call` or
    `## ▶ No action needed` stop is still queued for the stop judge, whose answer reaches the session through the
    delivery-only keepalive sleeper (stop-judge idea, step 7). write_stop_judge_pending skips slice-* sessions."""
    try:
        transcript = payload.get("transcript_path") or ""
        text = payload.get("last_assistant_message")
        if not isinstance(text, str) or not text.strip():
            text = final_assistant_text(transcript)
        if not text.strip() or payload.get("stop_hook_active"):
            return
        if is_compliant_header(text):
            write_stop_judge_pending(env, payload, text, transcript)
        elif is_compliant_header(text, NO_ACTION_HEADER):
            write_stop_judge_pending(env, payload, text, transcript, idle_classifier="autonomous-no-action")
    except Exception:  # noqa: BLE001 - the judge is optional
        pass


# Prefixed to every block reason: the rewrite must not re-print the whole turn.
BLOCK_PREAMBLE = (
    "Your previous message is already visible to the human; do not repeat it. "
    "Reply with ONLY the corrected ending: "
)

SIMPLE_FIX = (
    "Re-send your ending with the question in prose followed by a trailing "
    "<options> block as the very last lines (<options>, then 2 to 4 "
    "<option>text</option> lines, then </options>, nothing after it), or as an "
    "AskUserQuestion tool call if the options need descriptions, instead of "
    "burying the ask in prose."
)
COMPLEX_FIX = (
    "Re-send your ending with the ask as the last thing in the message: the "
    "heading `" + HEADER + "`, then the ask in bold, with nothing after it."
)
# The near-miss: the header is there but what follows is prose or a code block.
# Commands the human must run belong above the header, never under it.
COMPLEX_NEAR_MISS_FIX = (
    "Your `" + HEADER + "` header is not the last thing in the message: put "
    "the commands (or whatever the human has to read) above the header, then "
    "one to three bolded lines under it and nothing after."
)
# Used when the turn CLAIMED nothing was needed but is in fact asking for
# something. The fix is deliberately two-sided: the header may be the honest
# part and the ask the leftover, so dropping the ask is an equally valid repair.
def status_fix(header):
    """The two-sided repair for a status header (c or d) that sits over an ask."""
    return (
        "You ended with the `" + header + "` header, but this turn does "
        "appear to need something from the human. Either replace that header with "
        "the ask - a trailing <options> block (or AskUserQuestion) if it is a simple choice, otherwise the heading "
        "`" + HEADER + "` and the ask in bold with nothing after it - or, if the ask "
        "was a leftover you do not actually need answered, remove it and keep the "
        "header. Note that recommending the session end is itself an ask: the human "
        "still has to answer it."
    )


NO_ACTION_FIX = status_fix(NO_ACTION_HEADER)

# Used when a turn ends "No action needed" while a harness-tracked task is still
# running. Not an ask, so the fix is only about the header's honesty.
WAITING_FIX = (
    "You ended with the `" + NO_ACTION_HEADER + "` header, but a background task "
    "is still running, and that header reads as \"done\". Use the heading `"
    + WAITING_HEADER + "` instead, with one bolded line naming what you are "
    "waiting on and nothing after it."
)


def print_stats(state_dir):
    """Summarise log.jsonl, for the warn-mode review that decides whether to flip
    to block mode. Counts by verdict and by classifier, because the two answer
    different questions: verdict says how often the check fired, classifier says
    how often it cost an LLM call and how it reached its answer."""
    path = os.path.join(state_dir, "log.jsonl")
    if not os.path.isfile(path):
        sys.stdout.write("no log at %s\n" % path)
        return
    verdicts, classifiers, latencies, asks = {}, {}, [], []
    block_reasons = {}
    total = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            total += 1
            verdicts[rec.get("verdict", "?")] = verdicts.get(rec.get("verdict", "?"), 0) + 1
            cl = rec.get("classifier", "?")
            classifiers[cl] = classifiers.get(cl, 0) + 1
            if rec.get("verdict") == "block":
                block_reasons[cl] = block_reasons.get(cl, 0) + 1
            if cl.startswith("litellm"):
                latencies.append(rec.get("latency_ms") or 0)
            if rec.get("verdict") in ("warn", "block") and rec.get("ask"):
                asks.append((rec.get("kind"), rec.get("ask")))
    sys.stdout.write("turn-ending-check: %d verdicts in %s\n\n" % (total, path))
    sys.stdout.write("by verdict:\n")
    for k in sorted(verdicts, key=lambda x: -verdicts[x]):
        sys.stdout.write("  %-8s %5d  %5.1f%%\n" % (k, verdicts[k], 100.0 * verdicts[k] / max(total, 1)))
    sys.stdout.write("\nby classifier (how the verdict was reached):\n")
    for k in sorted(classifiers, key=lambda x: -classifiers[x]):
        sys.stdout.write("  %-28s %5d\n" % (k, classifiers[k]))
    blocked = verdicts.get("block", 0)
    if blocked:
        sys.stdout.write("\nblock rate: %d of %d turns (%.1f%%)\n" % (blocked, total, 100.0 * blocked / max(total, 1)))
        sys.stdout.write("blocks by reason (classifier):\n")
        for k in sorted(block_reasons, key=lambda x: -block_reasons[x]):
            sys.stdout.write("  %-28s %5d  %5.1f%%\n" % (k, block_reasons[k], 100.0 * block_reasons[k] / blocked))
    llm = len(latencies)
    sys.stdout.write("\nLLM calls: %d of %d turns (%.1f%%)" % (llm, total, 100.0 * llm / max(total, 1)))
    if latencies:
        latencies.sort()
        sys.stdout.write(", latency min/median/max %d/%d/%d ms"
                         % (latencies[0], latencies[len(latencies) // 2], latencies[-1]))
    sys.stdout.write("\n")
    shape_c = classifiers.get("compliant-no-action", 0)
    if shape_c:
        sys.stdout.write("shape (c) 'No action needed' endings: %d\n" % shape_c)
    shape_d = classifiers.get("compliant-waiting", 0)
    unbacked = classifiers.get("waiting-unbacked", 0)
    flagged_w = classifiers.get("no-action-while-waiting", 0)
    if shape_d or unbacked or flagged_w:
        sys.stdout.write(
            "shape (d) 'Waiting for background task' endings: %d backed, %d unbacked; "
            "'No action needed' while a task ran: %d\n" % (shape_d, unbacked, flagged_w))
    re_ok = classifiers.get("reentry-compliant", 0)
    re_bad = classifiers.get("reentry-noncompliant", 0)
    if re_ok or re_bad:
        sys.stdout.write("re-entry: %d compliant / %d not\n" % (re_ok, re_bad))
    if asks:
        sys.stdout.write("\nmost recent flagged asks (check these for false positives):\n")
        for kind, ask in asks[-15:]:
            sys.stdout.write("  [%s] %s\n" % (kind, ask[:110]))

# Added 2026-11-13: the owner corrected idle stops "should self terminate" 7 times. An idle
# "No action needed" ending that hands closing to the owner is an ask in disguise: the session
# can end itself. What's-next sessions are exempt (the owner reads their list before closing).
CLOSE_TO_OWNER_RE = re.compile(
    r"for you to (?:close|end|kill|terminate)|can be (?:closed|ended|terminated)|"
    r"(?:feel )?free to (?:close|end|terminate)|you (?:can|may|could) (?:close|end|terminate)|"
    r"left (?:it |this |the session )?(?:idle )?(?:open )?for you to",
    re.I)
CLOSE_TO_OWNER_FIX = (
    "You ended with the `" + NO_ACTION_HEADER + "` header but left closing the session to "
    "the owner. A finished session closes itself: run `/self-terminate` as your last action "
    "(it is not an ask). If something is still pending (a question, a nonce, a background task), "
    "say that with the matching ending instead."
)


SCHEDULE_CURL_RE = re.compile(r"curl\b[^\n]*-X\s*POST[^\n]*localhost:\d+/schedule(?![\w/-])|"
                              r"curl\b[^\n]*localhost:\d+/schedule(?![\w/-])[^\n]*-X\s*POST")
SCHEDULE_PENDING_RE = re.compile(r'"status"\s*:\s*"pending"')
SCHEDULE_ID_RE = re.compile(r'"id"\s*:\s*"?([\w-]+)"?')
TERMINATE_RE = re.compile(r"/terminate/")


def _is_tool_result_row(row):
    content = (row.get("message") or {}).get("content")
    return (isinstance(content, list) and content
            and all(isinstance(b, dict) and b.get("type") == "tool_result" for b in content))


def _is_prompt_row(row):
    """A user row that starts a turn: not tool_results, not a compaction summary."""
    return row.get("type") == "user" and not row.get("isCompactSummary") and not _is_tool_result_row(row)


def _result_text(block):
    content = block.get("content")
    if isinstance(content, list):
        return " ".join(str(b.get("text") or "") for b in content if isinstance(b, dict))
    return str(content or "")


def booked_followup(transcript_path):
    """(schedule id, terminated) for a follow-up booked in the current turn, else None.

    The current turn is everything after the last real user prompt (a user row that is
    not only tool_results). A booking is a Bash `curl -X POST .../schedule` whose tool_result
    carries `"status":"pending"`. `terminated` is true when the same turn already ran the
    self-terminate skill or the /terminate curl."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return None
    try:
        rows = _tail_rows(transcript_path)
    except OSError:
        return None
    turn = []
    for row in reversed(rows):
        if _is_prompt_row(row):
            break
        turn.append(row)
    turn.reverse()
    booking_ids = set()
    schedule_id = None
    terminated = False
    for row in turn:
        content = (row.get("message") or {}).get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use":
                inp = block.get("input") or {}
                if block.get("name") == "Bash":
                    cmd = str(inp.get("command") or "")
                    if SCHEDULE_CURL_RE.search(cmd):
                        booking_ids.add(block.get("id"))
                    if TERMINATE_RE.search(cmd):
                        terminated = True
                elif block.get("name") == "Skill" and "self-terminate" in str(inp.get("skill") or ""):
                    terminated = True
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in booking_ids:
                body = _result_text(block)
                if SCHEDULE_PENDING_RE.search(body):
                    m = SCHEDULE_ID_RE.search(body)
                    schedule_id = m.group(1) if m else "?"
    if schedule_id is None:
        return None
    return schedule_id, terminated


PARK_CURL_RE = re.compile(r"curl\b[^\n]*/sessions/[\w.-]+/park(?![\w/-])")
PARK_DRIVE_RE = re.compile(r'"mode"\s*:\s*"drive"')
PARK_OK_RE = re.compile(r'"ok"\s*:\s*true')


def parked_drive(transcript_path):
    """True when the current turn ran a `curl .../sessions/<name>/park` with mode "drive" whose tool_result
    carries `"ok":true`. `/park drive` hands the chat to a fresh process, so the turn ends silently and the
    hook has nothing to judge. A refused park (an error body) is not a finish line."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return False
    try:
        rows = _tail_rows(transcript_path)
    except OSError:
        return False
    turn = []
    for row in reversed(rows):
        if _is_prompt_row(row):
            break
        turn.append(row)
    turn.reverse()
    park_ids = set()
    for row in turn:
        content = (row.get("message") or {}).get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use" and block.get("name") == "Bash":
                cmd = str((block.get("input") or {}).get("command") or "")
                if PARK_CURL_RE.search(cmd) and PARK_DRIVE_RE.search(cmd):
                    park_ids.add(block.get("id"))
            elif block.get("type") == "tool_result" and block.get("tool_use_id") in park_ids:
                if PARK_OK_RE.search(_result_text(block)):
                    return True
    return False


JUDGE_DIRECTIVE_RE = re.compile(r"Session directive \((judge-decision|stop)\)")
JUDGE_LINE = "\U0001F916 Opus judge"


def _row_text(row):
    content = (row.get("message") or {}).get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(str(b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def judge_directive_turn(transcript_path):
    """The directive kind ("judge-decision" or "stop") when the current turn was started by a stop-judge
    `Session directive (...)` message, else None. The turn starts at the last real user row."""
    if not transcript_path or not os.path.isfile(transcript_path):
        return None
    try:
        rows = _tail_rows(transcript_path)
    except OSError:
        return None
    for row in reversed(rows):
        if _is_prompt_row(row):
            m = JUDGE_DIRECTIVE_RE.search(_row_text(row))
            return m.group(1) if m else None
    return None


def judge_line_fix(kind):
    line = ("\U0001F916 Opus judge answered: <choice> \u2014 <why>" if kind == "judge-decision"
            else "\U0001F916 Opus judge closed this session: <why>")
    return ("This turn was started by a stop-judge directive, and the owner sees nothing of it in the chat. "
            "Open your reply with the visible line `" + line + "` (the text the directive quoted), then continue.")


PARKED_WAITING_FIX = (
    "You ended with the `" + PARKED_HEADER + "` header while a background task is still running. A park ends "
    "this session's process and would kill it. Wait for the task (end with `" + WAITING_HEADER + "`) or "
    "abandon it explicitly, then park."
)


SCHEDULE_BOOKED_FIX = (
    "The follow-up is booked (schedule id %s): booking it is finishing, so run `/self-terminate` as your "
    "last action. Name the schedule id, sessionName, runAt in the owner's local time and and how to cancel "
    "it in the closing message. If a question, "
    "nonce or background task is still pending, say that with the matching ending instead."
)


def leaves_close_to_owner(declaration, env):
    name = (env.get("CLAUDE_SESSION_NAME") or "").strip()
    if not name or "whats-next" in name:
        return False
    return bool(CLOSE_TO_OWNER_RE.search(declaration))


def turn_state_dir():
    """TURN_CHECK_STATE_DIR, else <RULE_TOOLKIT_STATE_DIR>/turn-ending (standalone plugin), else the host default."""
    if os.environ.get("TURN_CHECK_STATE_DIR"):
        return os.environ["TURN_CHECK_STATE_DIR"]
    if os.environ.get("RULE_TOOLKIT_STATE_DIR"):
        return os.path.join(os.environ["RULE_TOOLKIT_STATE_DIR"], "turn-ending")
    return os.path.join(os.path.expanduser("~"), ".claude", "state", "turn-ending")


def main():
    if "--stats" in sys.argv:
        print_stats(turn_state_dir())
        return

    mode = os.environ.get("TURN_CHECK_MODE", "block").strip().lower()
    if mode not in ("warn", "block"):
        return  # "off", or anything unrecognised, disables the hook outright

    state_dir = turn_state_dir()

    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict):
            return
    except (ValueError, OSError):
        return  # malformed stdin is not this hook's problem to report

    # A session with nobody watching has nobody to ask. Unset means the session
    # was not launcher-spawned, i.e. a plain terminal, which does have a human.
    env = launcher_env(payload.get("session_id"))
    session_mode = (env.get("CLAUDE_SESSION_MODE") or "interactive").strip().lower()
    if session_mode == "autonomous":
        queue_autonomous_stop(env, payload)
        return
    if session_mode == "oneshot":
        return

    session = payload.get("session_id") or env.get("CLAUDE_SESSION_NAME") or "unknown"
    transcript = payload.get("transcript_path") or ""
    started = time.time()

    tail_box = [""]

    def finish(verdict, classifier, kind=None, ask="", message=None):
        log_verdict(state_dir, {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "session": session,
            "mode": mode,
            "verdict": verdict,
            "classifier": classifier,
            "kind": kind,
            "ask": (ask or "")[:300],
            "tail": tail_box[0],
            "latency_ms": int((time.time() - started) * 1000),
        })
        if message is None:
            return
        if verdict == "block":
            sys.stdout.write(json.dumps({"decision": "block",
                                         "reason": BLOCK_PREAMBLE + message}))
        else:
            sys.stdout.write(json.dumps({"systemMessage": message}))

    text = payload.get("last_assistant_message")
    if not isinstance(text, str) or not text.strip():
        text = final_assistant_text(transcript)
    if not text.strip():
        return  # nothing to judge
    tail_box[0] = strip_code(text).strip()[-300:]

    # Anti-loop guard: a blocked turn re-enters Stop with this set. One block per
    # turn, so a hook bug can never ping-pong with the agent. Never any output
    # here; only the cheap deterministic part runs, to log whether the rewrite
    # complied (surfaced by --stats).
    if payload.get("stop_hook_active"):
        reentry_ok = ("AskUserQuestion" in final_assistant_tools(transcript)
                      or has_options_block(text)
                      or is_compliant_header(text)
                      or any(is_compliant_header(text, h) for h, _, _ in STATUS_HEADERS))
        if not reentry_ok:
            body = strip_code(text)
            reentry_ok = not (NONCE_RE.search(body) or "?" in body)
        finish("pass", "reentry-compliant" if reentry_ok else "reentry-noncompliant")
        # The rewrite of a blocked ending is the ending the owner sees: queue it for the judge like a first-pass
        # one (2026-11-03..04: 19 of 99 no-ask endings were reentry-compliant and none were ever queued).
        if reentry_ok and "AskUserQuestion" not in final_assistant_tools(transcript) \
                and not has_options_block(text):
            if is_compliant_header(text):
                write_stop_judge_pending(env, payload, text, transcript)
            elif not any(is_compliant_header(text, h) for h in (WAITING_HEADER,)):
                write_stop_judge_pending(env, payload, text, transcript, idle_classifier="reentry-compliant")
        return

    # A turn that actually called AskUserQuestion already used shape (a). Checked
    # before any prose analysis, because its prose is allowed to look unresolved.
    if "AskUserQuestion" in final_assistant_tools(transcript):
        finish("pass", "askuserquestion")
        return

    # A trailing <options> block is the other shape (a): same reasoning, no LLM call.
    if has_options_block(text):
        finish("pass", "options-block")
        return

    # A turn started by a stop-judge directive must open with the visible judge line (step 9 of the stop-judge idea).
    directive_kind = judge_directive_turn(transcript)
    if directive_kind and JUDGE_LINE not in text:
        finish("block" if mode == "block" else "warn", "judge-line-missing", "simple",
               "answer a judge directive without the visible line", judge_line_fix(directive_kind))
        return

    # `/park drive` ends silently: the new process continues in this chat, so nothing is left to judge.
    if parked_drive(transcript):
        finish("pass", "parked-drive")
        return

    if (is_compliant_header(text) and ROOT_HANDOFF_RE.search(text) and not APPROVE_LINK_RE.search(text)
            and launcher_reachable(env)):
        finish("block" if mode == "block" else "warn", "root-handoff", "complex",
               "run a root command by hand", ROOT_HANDOFF_FIX)
        return

    if is_compliant_header(text):
        finish("pass", "compliant-header")
        write_stop_judge_pending(env, payload, text, transcript)
        return

    stripped = strip_code(text)

    # A nonce can only ever be shape (b) - the human has to type it - so this
    # needs no classifier and must not be softened by one.
    if NONCE_RE.search(stripped):
        verdict = "block" if mode == "block" else "warn"
        finish(verdict, "nonce", "complex",
               "type the confirmation nonce",
               "Your turn ends waiting on the human to type a confirmation nonce, "
               "but the nonce is buried in prose. " + COMPLEX_FIX)
        return

    # 7e: a booked POST /schedule follow-up is the finish line, so the session ends with /self-terminate.
    # After every ask check above (a real ask wins), before the status headers and the classifier.
    if (env.get("CLAUDE_SESSION_NAME") or "").strip() and not tasks_in_flight(payload) \
            and not windmill_request_pending(env) and "?" not in stripped:
        booked = booked_followup(transcript)
        if booked and not booked[1]:
            finish("block" if mode == "block" else "warn", "schedule-booked", "simple",
                   "follow-up booked (schedule id %s)" % booked[0], SCHEDULE_BOOKED_FIX % booked[0])
            return

    # Shapes (c) and (d) are evaluated AFTER the nonce check on purpose: the
    # human has to type a nonce, so "no action needed" or "waiting" above one is
    # false whatever else the message says, and that is settled deterministically.
    status_label = None
    status_header = None
    waiting_label = None
    in_flight = tasks_in_flight(payload)
    for header, credited, asks_label in STATUS_HEADERS:
        if not is_compliant_header(text, header):
            continue
        status_label = credited
        status_header = header
        head_idx = text.rfind(header)
        declaration = text[head_idx + len(header):].strip()

        # A question mark in the declaration line means this is an ask wearing
        # the wrong header - "nothing outstanding, want me to self-terminate?"
        # is a question the human still has to answer. Deterministic, because a
        # classifier is not needed to see a question mark in a one-line claim.
        if "?" in declaration:
            verdict = "block" if mode == "block" else "warn"
            finish(verdict, asks_label, "simple", declaration[:200], status_fix(header))
            return

        # "Done" is a false claim while a task is still running. Checked on the
        # (c) header only; the (d) header is the honest ending for that state.
        # A pending Windmill queue request is a background task the harness cannot see.
        if header == NO_ACTION_HEADER and (in_flight or windmill_request_pending(env)):
            verdict = "block" if mode == "block" else "warn"
            finish(verdict, "no-action-while-waiting", "simple",
                   "%d background task(s) still running" % in_flight, WAITING_FIX)
            return
        if header == PARKED_HEADER and (in_flight or windmill_request_pending(env)):
            verdict = "block" if mode == "block" else "warn"
            finish(verdict, "parked-while-waiting", "simple",
                   "%d background task(s) still running" % in_flight, PARKED_WAITING_FIX)
            return
        if header == NO_ACTION_HEADER and leaves_close_to_owner(declaration, env):
            verdict = "block" if mode == "block" else "warn"
            finish(verdict, "no-action-close-to-owner", "simple", declaration[:200], CLOSE_TO_OWNER_FIX)
            return
        if header == WAITING_HEADER and not in_flight and not windmill_request_pending(env):
            waiting_label = "waiting-unbacked"

        # Judge the body ABOVE the declaration, not the declaration itself. A
        # truthful status line is almost always phrased as a negated ask
        # ("nothing for you to decide", "nothing you need to run"), which trips
        # the statement-shaped half of the pre-filter every single time. Scanning
        # it would make every such turn pay for an LLM call to be told what the
        # line already said.
        stripped = strip_code(text[:head_idx])
        break
    no_action = status_label is not None

    lowered = stripped.lower()
    if "?" not in stripped and not any(p in lowered for p in ASK_PHRASES):
        # Nothing ask-shaped anywhere, so a shape (c) claim is corroborated and
        # costs nothing to accept. The distinct label is what makes shape (c)
        # measurable in --stats; an uncredited header falls through to
        # prefilter-clear instead, which is how the "last" rule stays visible.
        idle_label = (waiting_label or status_label) if no_action else "prefilter-clear"
        finish("pass", idle_label)
        if not idle_label.startswith(("compliant-waiting", "compliant-parked")) and not waiting_label:
            write_stop_judge_pending(env, payload, text, transcript, idle_classifier=idle_label)
        return

    # Plugin mode: the LLM judge runs only when an endpoint is configured (TURN_CHECK_LLM_URL); the stub is for tests.
    if not (os.environ.get("TURN_CHECK_LLM_URL") or os.environ.get("TURN_CHECK_LLM_STUB")):
        finish("pass", "classifier-off")
        return
    try:
        parsed, label = classify(
            stripped,
            os.environ.get("TURN_CHECK_LLM_STUB", "").strip().lower(),
            os.environ.get("TURN_CHECK_LLM_URL") or "",
            os.environ.get("TURN_CHECK_LLM_MODEL") or "mistral-small-latest",
            float(os.environ.get("TURN_CHECK_LLM_TIMEOUT") or 8),
            read_api_key(),
        )
    except Exception as exc:  # noqa: BLE001 - every failure fails open, by design
        finish("pass", "classifier-failed", ask=str(exc)[:200])
        return

    if not parsed.get("waiting_on_human"):
        finish("pass", label)
        # A status-header ending whose body tripped the pre-filter is still a no-ask stop; only a (backed or
        # unbacked) waiting ending is a running task, not an idle stop.
        if status_header != WAITING_HEADER:
            write_stop_judge_pending(env, payload, text, transcript, idle_classifier=label)
        return

    kind = parsed.get("kind") or "complex"
    ask = str(parsed.get("ask") or "").strip()

    # The turn claimed nothing was needed, but something is. Reported as its own
    # classifier label rather than an ordinary miss, because the two need
    # different fixes and the review in Step 8 should be able to tell them
    # apart: an ordinary miss is a formatting slip, while this is a turn that
    # asserted the wrong thing about itself.
    if no_action:
        verdict = "block" if mode == "block" else "warn"
        finish(verdict, label + "+contradiction", kind, ask,
               status_fix(status_header)
               + (" The ask appears to be: " + ask if ask else ""))
        return
    if kind == "simple" and (COMPLEX_ASK_RE.search(ask)
                             or COMPLEX_MESSAGE_RE.search(stripped)):
        kind = "complex"
        label += "+complex-override"
    elif kind == "simple" and FENCED_COMMAND_RE.search(text) \
            and RUN_DIRECTIVE_RE.search(stripped):
        kind = "complex"
        label += "+command-override"
    fix = SIMPLE_FIX if kind == "simple" else COMPLEX_FIX
    if kind == "complex" and HEADER in text:
        fix = COMPLEX_NEAR_MISS_FIX
    message = ("Your turn ends waiting on the human, but the ask is buried in prose. "
               + fix + (" The ask appears to be: " + ask if ask else ""))
    finish("block" if mode == "block" else "warn", label, kind, ask, message)


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - a crash here must not surface in every turn
        pass
