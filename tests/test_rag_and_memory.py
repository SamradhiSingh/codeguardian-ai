from common.memory import get_memory
from rag.retrieve import retrieve

QUESTIONS = {
    "How should SQL queries be built safely in Python?": "SQL",
    "subprocess with shell=True": "Command",
    "hard-coded AWS key in settings": "Hard-coded",
    "unpickle data from a cookie": "Deserial",
    "md5 for password storage": "Weak",
    "session token with random.choice": "Random",
    "requests verify=False": "Certificate",
    "path traversal in file download": "Path Traversal",
    "bare except pass hides errors": "Exception",
    "outdated package with CVE": "Vulnerable",
}


def test_retrieval_returns_relevant_sources():
    good = sum(1 for q, word in QUESTIONS.items() if any(word.lower() in h["title"].lower() for h in retrieve(q, k=3)))
    assert good >= 9, f"only {good}/10 queries returned the right source"
    hit = retrieve("parameterised query", k=1)[0]
    assert hit["source"] and hit["title"]


def test_feedback_and_override_are_remembered():
    m = get_memory()
    m.add_feedback("org/repo", "fp1", "false_positive", "asha", "test fixture")
    assert m.get_feedback("org/repo")["fp1"]["decision"] == "false_positive"
    m.add_override("pr-1", "org/repo", 7, "asha", "hotfix approved by security lead")
    assert m.list_overrides()[0]["user"] == "asha"
    assert m.seen_delivery("d-1") is False and m.seen_delivery("d-1") is True
