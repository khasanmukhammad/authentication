from django.contrib import admin
from .models import User, UserConfirmation


# Register your models here.
class UserModelAdmin(admin.ModelAdmin):
    list_display = ( 'id', 'email')

admin.site.register(User, UserModelAdmin)

class UserConfirmationModelAdmin(admin.ModelAdmin):
    list_display = ( 'id', 'code', 'user_email', 'expiration_time', 'is_confirmed' )

    @admin.display(description="Email")
    def user_email(self, obj):
        return obj.user.email

admin.site.register(UserConfirmation, UserConfirmationModelAdmin)