import requests
import logging
from django.conf import settings

logger = logging.getLogger(__name__)

class AIChatbotService:
    """Service to handle AI API calls"""
    
    def __init__(self):
        self.conversation_history = []
    
    def get_response_gemini(self, message):
        """Get response from Groq API"""
        url = "https://api.groq.com/openai/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.GROQ_API_KEY}",
            "Content-Type": "application/json"
        }
        
        self.conversation_history.append({"role": "user", "content": message})
        
        data = {
            "model": "llama-3.1-8b-instant",
            "messages": self.conversation_history[-10:],
            "temperature": 0.7,
            "max_tokens": 500
        }
        
        try:
            response = requests.post(url, headers=headers, json=data, timeout=30)
            if response.status_code == 429:
                return "⚠️ Rate limit reached. Please wait a moment and try again."
            response.raise_for_status()
            ai_response = response.json()['choices'][0]['message']['content']
            self.conversation_history.append({"role": "assistant", "content": ai_response})
            return ai_response
        except Exception as e:
            logger.error(f"Groq API error: {str(e)}")
            return "I'm having trouble connecting. Please try again later."

    def clear_history(self):
        """Clear conversation history"""
        self.conversation_history = []