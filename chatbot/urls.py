from django.urls import path
from . import views

urlpatterns = [
    path('', views.chatbot_view, name='chatbot'),
    path('api/message/', views.chatbot_api, name='chatbot_api'),
    path('api/clear/', views.clear_chat, name='clear_chat'),
]