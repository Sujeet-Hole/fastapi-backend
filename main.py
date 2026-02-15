# =========================
# IMPORTS
# =========================

from fastapi import FastAPI, HTTPException, Form, Depends   
from fastapi.security import OAuth2PasswordBearer

from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session

from passlib.context import CryptContext

from jose import jwt, JWTError

from datetime import datetime, timedelta


# =========================
# APP
# ========================= 

app = FastAPI()


# =========================
# DATABASE CONFIG
# =========================


DATABASE_URL = "mysql+pymysql://root:sakshi%4012@localhost:3306/testdb"

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine)

Base = declarative_base()


# =========================
# DATABASE MODEL
# =========================

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, index=True)
    password = Column(String(255))


Base.metadata.create_all(bind=engine)


# =========================
# SECURITY CONFIG
# =========================

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

SECRET_KEY = "sujeet@4635"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


# =========================
# DATABASE DEPENDENCY
# =========================

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# =========================
# HELPER FUNCTIONS
# =========================

def hash_password(password: str):
    return pwd_context.hash(password)


def verify_password(password: str, hashed_password: str):
    return pwd_context.verify(password, hashed_password)


def create_jwt_token(username: str):
    payload = {
        "sub": username,
        "iat": datetime.utcnow(),
        "exp": datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def verify_jwt_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")

        if username is None:
            raise HTTPException(status_code=401, detail="Invalid token")

        return username

    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"}
        )


# =========================
# ROUTES
# =========================

# -------- REGISTER --------
@app.post("/registration")
def registration(
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(User.username == username).first()
    if user:
        raise HTTPException(status_code=400, detail="User already exists")

    new_user = User(
        username=username,
        password=hash_password(password)
    )

    db.add(new_user)
    db.commit()

    return {"message": "Registration successful"}


# -------- LOGIN --------
@app.post("/login")
def login(
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(User.username == username).first()

    if not user or not verify_password(password, user.password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_jwt_token(username)

    return {
        "access_token": token,
        "token_type": "bearer"
    }


# -------- PROTECTED ROUTE --------
@app.get("/dashboard")
def dashboard(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    username = verify_jwt_token(token)

    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    return {
        "message": "Welcome to dashboard",
        "username": username
    }


# -------- LOGOUT --------
@app.post("/logout")
def logout():
    """
    JWT is stateless.
    Server does nothing.
    Client must delete the token.
    """
    return {"message": "Client should delete the JWT token"}




