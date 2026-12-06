# expect: SLOP002, SLOP005, SLOP006, SLOP008
def load_settings(path, overrides={}):
    f = open(path)
    text = f.read()
    settings = eval(text)
    settings.update(overrides)
    return settings


API_KEY = "sk_live_51HxYzAbCdEfGhIjKlMnOp"