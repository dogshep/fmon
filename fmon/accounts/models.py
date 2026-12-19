import uuid

from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models
from django.db.models.functions import Lower


class UserQuerySet(models.QuerySet):
    def delete(self):
        raise TypeError("accounts are disabled, never deleted")


class UserManager(BaseUserManager.from_queryset(UserQuerySet)):
    def create_user(self, email, display_name, password, **extra):
        user = self.model(email=self.model.clean_email(email), display_name=display_name, **extra)
        user.set_password(password)
        user.save(force_insert=True, using=self._db)
        return user

    def get_by_natural_key(self, email):
        return self.get(email=self.model.clean_email(email))


class User(AbstractBaseUser):
    """A person. Waits for a second factor until one is confirmed."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(unique=True)
    display_name = models.CharField(max_length=150)
    is_platform_admin = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    must_change_password = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    EMAIL_FIELD = "email"
    REQUIRED_FIELDS = ["display_name"]

    class Meta:
        db_table = "app_user"
        constraints = [models.UniqueConstraint(Lower("email"), name="app_user_email_ci")]

    def __str__(self):
        return self.email

    @staticmethod
    def clean_email(email):
        return (email or "").strip().lower()

    def save(self, *args, **kwargs):
        self.email = self.clean_email(self.email)
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise TypeError("accounts are disabled, never deleted")
