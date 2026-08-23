from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

db = SQLAlchemy()

# Rate limiting keyed by remote address by default; individual routes layer
# on identifier-based (username/email) limits in addition to this.
limiter = Limiter(key_func=get_remote_address)
