# expect: SLOP003, SLOP009, SLOP010
def validate(user, email):
    assert (user is not None, "user required")
    if email == None:
        return False
    return True
    print("validated")