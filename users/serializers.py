from wsgiref import validate

from django.contrib.auth import authenticate
from django.contrib.auth.models import update_last_login
from django.contrib.auth.password_validation import validate_password
from django.core.validators import FileExtensionValidator
from django.shortcuts import get_object_or_404
from django.views.generic import detail
from rest_framework import serializers, authentication
from rest_framework.exceptions import ValidationError, NotFound, PermissionDenied
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer, TokenRefreshSerializer
from rest_framework_simplejwt.tokens import AccessToken

from shared.utility import send_email, check_user_type
from .models import User, CODE_VERIFIED, DONE, PHOTO_DONE, NEW


class SignUpSerializer(serializers.ModelSerializer):
    id = serializers.UUIDField(read_only=True)

    def __init__(self, *args, **kwargs):
        super(SignUpSerializer, self).__init__(*args, **kwargs)
        self.fields['email'] = serializers.CharField(required=False)

    class Meta:
        model = User
        fields = (
            'id',
            'auth_status'
        )

        extra_kwargs = {
            'auth_status': {'read_only': True, 'required': False},
        }

    def create(self, validated_data):
        user = super(SignUpSerializer, self).create(validated_data)

        code = user.create_verify_code()
        send_email(user.email, code)

        user.save()
        return user

    def validate(self,data):
        super(SignUpSerializer, self).validate(data)
        data = self.auth_validate(data)
        return data

    def auth_validate(self, data):
        email = str(data['email']).lower()

        if not email:
            raise serializers.ValidationError(
                {
                    "success": False,
                    "message": "Email is required"
                }
            )
        data['email'] = email
        return data

    def validate_email(self, value):
        value = value.lower()
        if value and User.objects.filter(email=value).exists():
            data = {
                "success": False,
                "message": "Email is already registered"
            }
            raise ValidationError(data)
        return value

    def to_representation(self, instance):
        data = super(SignUpSerializer, self).to_representation(instance)
        data.update(instance.token())
        return data

class ChangeUserInformation(serializers.Serializer):
    first_name = serializers.CharField(write_only=True, required=True)
    last_name = serializers.CharField(write_only = True, required=True)
    username = serializers.CharField(write_only=True, required=True)
    password = serializers.CharField(write_only=True, required=True)
    confirm_password = serializers.CharField(write_only=True, required=True)

    def validate(self, data):
        password = data.get('password', None)
        confirm_password = data.get('confirm_password', None)
        if password != confirm_password:
            raise ValidationError({
                "message": "Passwords don't match"
            })
        if password:
            validate_password(password)
            validate_password(confirm_password)
        return data

    def validate_username(self, username):
        if len(username) < 3 or len(username) > 30:
            raise ValidationError({
                "message": "Username must be between 3 and 30 characters"
            })
        if username.isdigit():
            raise ValidationError({
                "message": "This username is entirely numeric"
            })
        return username

    def validate_first_name(self, first_name):
        if len(first_name) < 3 or len(first_name) > 30:
            raise ValidationError({
                "message": "First name must be between 3 and 30 characters"
            })
        if first_name.isdigit():
            raise ValidationError({
                "message": "This first name is entirely numeric"
            })
        return first_name

    def validate_last_name(self, last_name):
        if len(last_name) < 3 or len(last_name) > 30:
            raise ValidationError({
                "message": " Last name must be between 3 and 30 characters"
            })
        if last_name.isdigit():
            raise ValidationError({
                "message": "This last name is entirely numeric"
            })
        return last_name

    def update(self, instance, validated_data):

        instance.first_name = validated_data.get('first_name', instance.first_name)
        instance.last_name = validated_data.get('last_name', instance.last_name)
        instance.username = validated_data.get('username', instance.username)
        instance.password = validated_data.get('password', instance.password)
        if validated_data.get('password'):
            instance.set_password(validated_data.get('password'))
        if instance.auth_status == CODE_VERIFIED:
            instance.auth_status = DONE
        instance.save()
        return instance


class ChangeUserPhotoSerializer(serializers.Serializer):
    photo = serializers.ImageField(validators=[FileExtensionValidator([".jpg", ".jpeg", "png", ".heic", ".heif"])])

    def update(self, instance, validated_data):
        photo = validated_data.get('photo')
        if photo:
            instance.image = photo
            instance.auth_status = PHOTO_DONE
            instance.save()
        return instance

class LoginSerializer(TokenObtainPairSerializer):

    def __init__(self, *args, **kwargs):
        super(LoginSerializer, self).__init__(*args, **kwargs)
        self.fields['username'] = serializers.CharField(read_only=True, required=False)
        self.fields['userinput'] = serializers.CharField(required=True)

    def auth_validate(self, data):
        user_input = data.get('userinput')
        if check_user_type(user_input) == 'username':
            username = user_input
        elif check_user_type(user_input) == 'email':
            user = self.get_user(email__iexact=user_input)
            username = user.username
        else:
            data={
                "success": False,
                "message": "You must enter email or username"
            }
            raise ValidationError(data)

        authentication_kwargs={
            self.username_field: username,
            'password': data['password']
        }

        # userni satstusi tekshirilishi kerek. Chunki roxyatan otmasdan login qilishga urinishi mumkin

        current_user = User.objects.filter(username__iexact=username).first()

        if current_user is not None and current_user.auth_status in [NEW, CODE_VERIFIED ]:
            raise ValidationError({
                "success": False,
                "message": "You are not completely registered"
            })
        user = authenticate(**authentication_kwargs)
        if user is not None:
            self.user = user
        else:
            raise ValidationError({
                "success": False,
                "message": "Sorry, login or password is incorrect. Please check and try again."
            })

    def validate(self, data):
        self.auth_validate(data)
        if self.user.auth_status not in [DONE, PHOTO_DONE]:
            raise PermissionDenied("You can not login. Permission denied")
        data = self.user.token()
        data['auth_status'] = self.user.auth_status
        data['full_name'] = self.user.full_name
        return data

    def get_user(self, **kwargs):
        users = User.objects.filter(**kwargs)
        if not users.exists():
            raise ValidationError({
                "message": "Active account not found"
            })
        return users.first()

class LoginRefreshSerializer(TokenRefreshSerializer):
    def validate(self, attrs):
        data = super(). validate(attrs)
        access_token_instance = AccessToken(data['access'])
        user_id  = access_token_instance['user_id']
        user = get_object_or_404(User, id=user_id)
        update_last_login(None, user)
        return data

class LogoutSerializer(serializers.Serializer):
    refresh =  serializers.CharField()



class ForgotPasswordSerializer(serializers.Serializer):
    email = serializers.CharField(write_only=True, required=True)

    def validate(self, data):
        email = data.get('email', None)
        if email is None:
            raise ValidationError({
                "success": False,
                "message": "Email must be provided"
            })
        user = User.objects.filter(email__iexact=email)
        if not user.exists():
            raise NotFound(detail="User not found.")
        data['user'] = user.first()
        return data


class ResetPasswordSerializer(serializers.ModelSerializer):
    id = serializers.UUIDField(read_only=True)
    password = serializers.CharField(min_length=8, write_only=True, required=True)
    confirm_password = serializers.CharField(min_length=8,  write_only=True, required=True)

    class Meta:
        model = User
        fields = (
            'id',
            'password',
            'confirm_password',
        )


    def validate(self, data):
        password = data.get('password', None)
        confirm_password = data.get('confirm_password', None)
        if password != confirm_password:
            raise ValidationError({
                'success': False,
                'message': "Passwords must match."
            })
        if password:
            validate_password(password)
        return data

    def update(self, instance, validated_data):
        password = validated_data.pop('password')
        instance.set_password(password)
        return super(ResetPasswordSerializer, self).update(instance, validated_data)
