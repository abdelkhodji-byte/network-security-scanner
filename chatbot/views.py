from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.contrib.auth.decorators import login_required
from .services import AIChatbotService
import json

chatbot_service = AIChatbotService()

@login_required(login_url='/login/')
def chatbot_view(request):
    """Render the chatbot page"""
    return render(request, 'chatbot/chatbot.html')

@csrf_exempt
@require_http_methods(["POST"])
def chatbot_api(request):
    """API endpoint for chatbot messages"""
    try:
        data = json.loads(request.body)
        message = data.get('message', '')
        
        if not message:
            return JsonResponse({'error': 'No message provided'}, status=400)
        
        response = chatbot_service.get_response_gemini(message)
        return JsonResponse({'response': response})
    
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)

@csrf_exempt
@require_http_methods(["POST"])
def clear_chat(request):
    """Clear conversation history"""
    chatbot_service.clear_history()
    return JsonResponse({'status': 'success'})