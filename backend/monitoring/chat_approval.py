"""A "yes" typed in the chat is an attempt, never an approval (AG-79).

A request waiting for approval is only answered with the approval functions of
backend/security/approval.py. A user may still type "yes" or "j'approuve" in
the chat: nothing is approved, and the attempt is logged with
``record_approval_attempt`` (backend/monitoring/approval_log.py).

Only a short message made of nothing but approval words counts, so a normal
question that contains "ok" or "yes" is not logged. The text is never stored.
"""
import re
import unicodedata

# Words that say yes (without accents, lower case).
_YES_WORDS = frozenset({
    "yes", "yep", "yeah", "ok", "okay", "sure", "approve", "approved", "accept", "accepted",
    "confirm", "confirmed", "agree", "agreed",
    "oui", "accord", "approuve", "approuver", "accepte", "accepter", "confirme", "confirmer",
    "valide", "valider",
})
# Words that may come with them, for example "yes please" or "oui je l'approuve".
_OTHER_WORDS = frozenset({
    "i", "it", "this", "that", "please", "the", "action", "request", "go", "ahead",
    "je", "j", "l", "la", "le", "d", "ca", "cette", "demande", "vas", "y", "s", "il", "te", "plait",
})
_MAX_WORDS = 8


def is_chat_approval(message: str) -> bool:
    """True if the whole message only says yes."""
    # "Ça" -> "ca": split the accents from the letters, then drop them.
    plain = unicodedata.normalize("NFKD", message.casefold())
    plain = "".join(char for char in plain if not unicodedata.combining(char))
    words = re.findall(r"\w+", plain)
    return (
        0 < len(words) <= _MAX_WORDS
        and any(word in _YES_WORDS for word in words)
        and all(word in _YES_WORDS or word in _OTHER_WORDS for word in words)
    )
