from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, select
from jose import jwt, JWTError

from database.session import get_session, create_db_and_tables
from models.user import User, UserCreate, UserResponse, UserUpdate
from models.patient import Patient, PatientCreate, PatientResponse
from models.blacklist import TokenBlacklist
from auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    get_current_user,
    get_current_active_user,
    get_current_doctor,
    get_current_admin,
    generate_reset_token,
    generate_2fa_secret,
    get_2fa_provisioning_uri,
    verify_2fa_code,
    oauth2_scheme,
    SECRET_KEY,
    ALGORITHM,
    ACCESS_TOKEN_EXPIRE_MINUTES,
    TEMP_TOKEN_EXPIRE_MINUTES,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_db_and_tables()
    yield


app = FastAPI(title="HealthTrack API", version="1.0.0", lifespan=lifespan)


# ============================================================
# AUTHENTICATION ENDPOINTS
# ============================================================
@app.post("/register", response_model=UserResponse, status_code=201)
def register_user(user_data: UserCreate, session: Session = Depends(get_session)):
    """
    Register a new user.
    """
    existing_username = session.exec(
        select(User).where(User.username == user_data.username)
    ).first()
    if existing_username:
        raise HTTPException(status_code=409, detail="Username already registered")

    existing_email = session.exec(
        select(User).where(User.email == user_data.email)
    ).first()
    if existing_email:
        raise HTTPException(status_code=409, detail="Email already registered")

    user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hash_password(user_data.password),
        full_name=user_data.full_name,
        role=user_data.role,
    )
    session.add(user)
    session.commit()
    session.refresh(user)
    return user


@app.post("/login")
def login_user(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session),
):
    """
    Login a user and return a JWT token.
    """
    user = session.exec(
        select(User).where(User.username == form_data.username)
    ).first()

    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")

    if user.two_factor_enabled:
        temp_token = create_access_token(
            data={"sub": user.username, "scope": "2fa_pending"},
            expires_delta=timedelta(minutes=TEMP_TOKEN_EXPIRE_MINUTES),
        )
        return {
            "requires_2fa": True,
            "temp_token": temp_token,
            "token_type": "bearer",
        }

    user.last_login = datetime.utcnow()
    session.add(user)
    session.commit()

    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/logout")
def logout_user(
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """
    Logout a user - add the current token to the blacklist.
    """
    payload = decode_access_token(token)
    expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)

    blacklisted = TokenBlacklist(token=token, expires_at=expires_at)
    session.add(blacklisted)
    session.commit()

    return {"message": "Successfully logged out"}


# ============================================================
# PASSWORD RESET ENDPOINTS (Exercise 2)
# ============================================================
@app.post("/forgot-password")
def forgot_password(email: str, session: Session = Depends(get_session)):
    """
    Request a password reset.
    """
    user = session.exec(select(User).where(User.email == email)).first()

    generic_response = {
        "message": "If that email is registered, a reset link has been sent."
    }

    if not user:
        return generic_response

    token = generate_reset_token()
    user.reset_token = token
    user.reset_token_expires = datetime.utcnow() + timedelta(hours=1)
    session.add(user)
    session.commit()

    generic_response["reset_token_for_testing"] = token
    return generic_response


@app.post("/reset-password")
def reset_password(
    token: str, new_password: str, session: Session = Depends(get_session)
):
    """
    Reset the password using a token.
    """
    user = session.exec(select(User).where(User.reset_token == token)).first()

    if not user or not user.reset_token_expires:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")

    if datetime.utcnow() > user.reset_token_expires:
        raise HTTPException(status_code=400, detail="Reset token has expired")

    if len(new_password) < 8:
        raise HTTPException(
            status_code=422, detail="Password must be at least 8 characters"
        )

    user.hashed_password = hash_password(new_password)
    user.reset_token = None
    user.reset_token_expires = None
    session.add(user)
    session.commit()

    return {"message": "Password has been reset successfully"}


# ============================================================
# 2FA ENDPOINTS (Exercise 5)
# ============================================================
@app.post("/users/enable-2fa")
def enable_2fa(
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """
    Generate a 2FA secret for the user and return the provisioning URI.
    """
    secret = generate_2fa_secret()
    current_user.two_factor_secret = secret
    session.add(current_user)
    session.commit()

    return {
        "secret": secret,
        "provisioning_uri": get_2fa_provisioning_uri(secret, current_user.username),
        "message": "Scan this in your authenticator app, then confirm with /users/verify-2fa",
    }


@app.post("/users/verify-2fa")
def verify_2fa(
    code: str,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    """Verify the code and, if correct, turn on 2FA for this account."""
    if not current_user.two_factor_secret:
        raise HTTPException(status_code=400, detail="2FA has not been set up yet")

    if not verify_2fa_code(current_user.two_factor_secret, code):
        raise HTTPException(status_code=400, detail="Invalid 2FA code")

    current_user.two_factor_enabled = True
    session.add(current_user)
    session.commit()

    return {"message": "2FA has been enabled"}


@app.post("/login-2fa")
def login_with_2fa(
    temp_token: str, code: str, session: Session = Depends(get_session)
):
    """
    Second step of a 2FA login.
    """
    try:
        payload = jwt.decode(temp_token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired temp token")

    if payload.get("scope") != "2fa_pending":
        raise HTTPException(status_code=401, detail="Invalid token scope")

    username = payload.get("sub")
    user = session.exec(select(User).where(User.username == username)).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    if not verify_2fa_code(user.two_factor_secret, code):
        raise HTTPException(status_code=400, detail="Invalid 2FA code")

    user.last_login = datetime.utcnow()
    session.add(user)
    session.commit()

    access_token = create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}


# ============================================================
# PROTECTED USER ENDPOINTS
# ============================================================
@app.get("/users/me", response_model=UserResponse)
def get_current_user_profile(current_user: User = Depends(get_current_active_user)):
    """Get the current user's profile."""
    return current_user


@app.put("/users/me", response_model=UserResponse)
def update_current_user_profile(
    user_update: UserUpdate,
    current_user: User = Depends(get_current_active_user),
    session: Session = Depends(get_session),
):
    """Update the current user's profile."""
    update_data = user_update.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(current_user, key, value)
    current_user.updated_at = datetime.utcnow()

    session.add(current_user)
    session.commit()
    session.refresh(current_user)
    return current_user


@app.get("/users", response_model=list[UserResponse])
def list_users(
    skip: int = 0,
    limit: int = 10,
    role: Optional[str] = None,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):
    """List all users (admin only)."""
    query = select(User)
    if role:
        query = query.where(User.role == role)
    query = query.offset(skip).limit(limit)
    return session.exec(query).all()


# ============================================================
# ROLE-BASED PATIENT ENDPOINTS (Exercise 3)
# ============================================================
@app.post("/patients", response_model=PatientResponse, status_code=201)
def create_patient_record(
    patient_data: PatientCreate,
    current_user: User = Depends(get_current_active_user),
    session: Session = Depends(get_session),
):
    """Create the patient record linked to the currently logged in user."""
    existing = session.exec(
        select(Patient).where(Patient.user_id == current_user.id)
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="Patient record already exists")

    patient = Patient(
        user_id=current_user.id,
        doctor_id=patient_data.doctor_id,
        medical_history=patient_data.medical_history,
    )
    session.add(patient)
    session.commit()
    session.refresh(patient)
    return patient


@app.get("/patients", response_model=list[PatientResponse])
def list_patients(
    current_user: User = Depends(get_current_doctor),
    session: Session = Depends(get_session),
):
    """Only doctors and admins can view all patients."""
    return session.exec(select(Patient)).all()


@app.get("/patients/{patient_id}", response_model=PatientResponse)
def get_patient(
    patient_id: int,
    current_user: User = Depends(get_current_active_user),
    session: Session = Depends(get_session),
):
    """Only the patient themselves, their doctor, or an admin can view this record."""
    patient = session.get(Patient, patient_id)
    if not patient:
        raise HTTPException(status_code=404, detail="Patient not found")

    is_self = patient.user_id == current_user.id
    is_their_doctor = patient.doctor_id == current_user.id
    is_admin = current_user.role == "admin"

    if not (is_self or is_their_doctor or is_admin):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this patient's record",
        )

    return patient