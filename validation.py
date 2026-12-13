def is_valid_email(email):
    local, separator, domain = email.partition("@")
    return (
        bool(separator)
        and bool(local)
        and "@" not in domain
        and "." in domain
        and not domain.startswith(".")
        and not domain.endswith(".")
        and not any(char.isspace() for char in email)
    )
