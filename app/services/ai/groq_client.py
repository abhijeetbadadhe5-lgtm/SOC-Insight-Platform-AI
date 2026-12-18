from typing import Optional, List, Dict, Any
import json
import logging
import time

from app.config import settings

logger = logging.getLogger("soc_insight_ai.ai.groq_client")


class GroqClient:

    def __init__(self):
        self.api_key = settings.GROQ_API_KEY
        self.model = settings.GROQ_MODEL
        self.max_tokens = settings.GROQ_MAX_TOKENS
        self.temperature = settings.GROQ_TEMPERATURE
        self._client = None

    def _get_client(self):
        if self._client is None:
            try:
                from groq import Groq
                self._client = Groq(api_key=self.api_key)
            except ImportError:
                logger.error("Groq SDK not installed. Run: pip install groq")
                self._client = None
            except Exception as e:
                logger.error(f"Failed to initialize Groq client: {e}")
                self._client = None
        return self._client

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def chat_completion(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        json_mode: bool = False,
    ) -> Optional[str]:
        if not self.is_configured():
            logger.warning("Groq API key not configured, falling back to rule-based generation")
            return None

        client = self._get_client()
        if client is None:
            return None

        try:
            kwargs = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "max_tokens": max_tokens or self.max_tokens,
                "temperature": temperature if temperature is not None else self.temperature,
            }

            if json_mode:
                kwargs["response_format"] = {"type": "json_object"}

            start_time = time.time()
            response = client.chat.completions.create(**kwargs)
            duration = round(time.time() - start_time, 2)

            content = response.choices[0].message.content
            logger.info(f"Groq completion succeeded in {duration}s, tokens_used={response.usage.total_tokens if response.usage else 'unknown'}")
            return content

        except Exception as e:
            logger.error(f"Groq API call failed: {e}")
            return None

    def chat_completion_json(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        raw_response = self.chat_completion(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            json_mode=True,
        )

        if raw_response is None:
            return None

        try:
            cleaned = raw_response.strip()
            if cleaned.startswith("```json"):
                cleaned = cleaned[7:]
            if cleaned.startswith("```"):
                cleaned = cleaned[3:]
            if cleaned.endswith("```"):
                cleaned = cleaned[:-3]
            return json.loads(cleaned.strip())
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Groq JSON response: {e}")
            return None

    def multi_turn_completion(
        self,
        messages: List[Dict[str, str]],
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
    ) -> Optional[str]:
        if not self.is_configured():
            return None

        client = self._get_client()
        if client is None:
            return None

        try:
            response = client.chat.completions.create(
                model=self.model,
                messages=messages,
                max_tokens=max_tokens or self.max_tokens,
                temperature=temperature if temperature is not None else self.temperature,
            )
            return response.choices[0].message.content
        except Exception as e:
            logger.error(f"Groq multi-turn completion failed: {e}")
            return None

    def summarize_text(self, text: str, max_words: int = 200) -> Optional[str]:
        system_prompt = (
            "You are a professional cybersecurity SOC analyst assistant. "
            "Summarize the provided security data concisely and accurately."
        )
        user_prompt = f"Summarize the following in no more than {max_words} words:\n\n{text}"
        return self.chat_completion(system_prompt, user_prompt, max_tokens=max_words * 2)