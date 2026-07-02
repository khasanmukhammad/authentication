import random
import uuid
from datetime import datetime, timedelta
from os import access

from django.contrib.auth.models import AbstractUser
from django.core.validators import FileExtensionValidator
from django.db import models
from django.db.models import CheckConstraint, Q
from django.utils.regex_helper import normalize
from rest_framework_simplejwt.tokens import RefreshToken

from shared.models import BaseModel

ORDINARY_USER, MANAGER, ADMIN = ("ordinary_user", "manager", "admin")
NEW, CODE_VERIFIED, DONE, PHOTO_DONE = ("new", "code_verified", "done", "photo_done")

class User(AbstractUser, BaseModel):
    USER_ROLES = (
        (ORDINARY_USER, ORDINARY_USER),
        (MANAGER, MANAGER),
        (ADMIN, ADMIN),
    )
    AUTH_STATUS = (
        (NEW, NEW),
        (CODE_VERIFIED, CODE_VERIFIED),
        (DONE, DONE),
        (PHOTO_DONE, PHOTO_DONE),
    )

    user_roles = models.CharField(max_length = 30, choices=USER_ROLES, default=ORDINARY_USER)
    auth_status = models.CharField(max_length=30, choices=AUTH_STATUS, default=NEW)
    email = models.EmailField(unique=True)
    photo = models.ImageField(null = True, blank = True, upload_to = "media/user_photo",
                              validators=[FileExtensionValidator(["jpg", "png", "jpeg", "heif", "heic"])])

    def __str__(self):
        return self.username

    @property
    def full_name(self):
        return f"{self.first_name} {self.last_name}"

    def create_verify_code(self):
        code = "".join([str(random.randint(0, 1000)%10) for i in range(4)])
        now = datetime.now()
        UserConfirmation.objects.create(
            user_id=self.id,
            code=code,
            expiration_time=now + timedelta(minutes=5),
        )
        return code

    def check_username(self):
        if not self.username:
            temp_username = f'user-{uuid.uuid4().__str__().split("-")[-1]}'
            while User.objects.filter(username=temp_username).exists():
                temp_username = f'{temp_username}{random.randint(0,10)}'
            self.username = temp_username

    def check_email(self):
        if self.email:
            normalize_email = self.email.lower()
            self.email = normalize_email

    def check_pass(self):
        if not self.password:
            temp_password = f'password-{uuid.uuid4().__str__().split("-")[-1]}'
            self.password = temp_password

    def hash_password(self):
        if not self.password.startswith("pbkdf2_sha256"):
            self.set_password(self.password)

    def token(self):
        refresh_token = RefreshToken.for_user(self)
        return {
            "access": str(refresh_token.access_token),
            "refresh": str(refresh_token),
        }
    def save(self, *args, **kwargs):
        self.clean()
        super(User, self).save(*args, **kwargs)

    def clean(self):
        self.check_email()
        self.check_pass()
        self.check_username()
        self.hash_password()

EMAIL_EXPIRE = 5



class UserConfirmation(BaseModel):
    code = models.CharField(max_length = 4)
    user = models.ForeignKey('users.User', models.CASCADE, related_name='verify_codes')
    expiration_time = models.DateTimeField(null=True)
    is_confirmed = models.BooleanField(default=False)

    def __str__(self):
        return str(self.user.__str__())

    def save(self, *args, **kwargs):
        self.expiration_time = datetime.now() + timedelta(minutes=EMAIL_EXPIRE)
        super(UserConfirmation, self).save(*args, **kwargs)