from django.db import models


class KeyCheck(models.Model):
    """A known value encrypted with each key, to verify the key at start-up."""

    key_id = models.CharField(primary_key=True, max_length=32)
    ciphertext = models.BinaryField()
    nonce = models.BinaryField()

    class Meta:
        db_table = "key_check"
