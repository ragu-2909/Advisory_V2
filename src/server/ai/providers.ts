import { z } from 'zod';

export interface ModelRequest { system: string; prompt: string; maxOutputTokens: number; timeoutMs: number; signal?: AbortSignal }
export interface ModelUsage { inputTokens: number; outputTokens: number; estimatedCostUsd: number }
export interface ModelResponse<T> { value: T; usage: ModelUsage; provider: string; model: string }
export interface AiProvider { invokeStructured<T>(request: ModelRequest, schema: z.ZodType<T>): Promise<ModelResponse<T>> }

export class MockAiProvider implements AiProvider {
  constructor(private readonly fixture: unknown = { conclusion: 'Additional enterprise evidence is required.', confidence: 'unknown' }) {}
  async invokeStructured<T>(_request: ModelRequest, schema: z.ZodType<T>): Promise<ModelResponse<T>> {
    return { value: schema.parse(this.fixture), usage: { inputTokens: 120, outputTokens: 32, estimatedCostUsd: 0 }, provider: 'mock', model: 'deterministic-fixture-v1' };
  }
}

export class OpenAiProvider implements AiProvider {
  constructor(private readonly apiKey: string, private readonly model: string) {}
  async invokeStructured<T>(request: ModelRequest, schema: z.ZodType<T>): Promise<ModelResponse<T>> {
    const controller = new AbortController(); const timeout = setTimeout(() => controller.abort(), request.timeoutMs);
    try {
      const response = await fetch('https://api.openai.com/v1/responses', { method: 'POST', headers: { Authorization: `Bearer ${this.apiKey}`, 'Content-Type': 'application/json' }, signal: controller.signal, body: JSON.stringify({ model: this.model, instructions: request.system, input: request.prompt, max_output_tokens: request.maxOutputTokens }) });
      if (!response.ok) throw new Error(`OpenAI request failed (${response.status})`);
      const body = await response.json() as { output_text?: string; usage?: { input_tokens?: number; output_tokens?: number } };
      const parsed = schema.parse(JSON.parse(body.output_text ?? '{}'));
      return { value: parsed, provider: 'openai', model: this.model, usage: { inputTokens: body.usage?.input_tokens ?? 0, outputTokens: body.usage?.output_tokens ?? 0, estimatedCostUsd: 0 } };
    } finally { clearTimeout(timeout); }
  }
}

export class AnthropicProvider implements AiProvider {
  constructor(private readonly apiKey: string, private readonly model: string) {}
  async invokeStructured<T>(request: ModelRequest, schema: z.ZodType<T>): Promise<ModelResponse<T>> {
      const timeout = AbortSignal.timeout(request.timeoutMs);
      const signal = request.signal ? AbortSignal.any([timeout, request.signal]) : timeout;
      const response = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST', redirect: 'error', signal,
        headers: { Authorization: `Bearer ${this.apiKey}`, 'anthropic-version': '2026-10-21', 'content-type': 'application/json' },
        body: JSON.stringify({
          model: this.model, system: request.system, max_tokens: request.maxOutputTokens,
          output_config: { format: { type: 'json_schema', schema: z.toJSONSchema(schema) } },
          messages: [{ role: 'user', content: request.prompt }]
        })
      });
      if (!response.ok) throw new Error(`Anthropic request failed (${response.status})`);
      const body = await response.json() as { stop_reason?: string; content?: Array<{ type: string; text?: string }>; usage?: { input_tokens?: number; output_tokens?: number } };
      if (body.stop_reason !== 'end_turn') throw new Error('Anthropic did not complete the structured response');
      const text = body.content?.find(c => c.type === 'text')?.text ?? '{}';
      return { value: schema.parse(JSON.parse(text)), provider: 'anthropic', model: this.model, usage: { inputTokens: body.usage?.input_tokens ?? 0, outputTokens: body.usage?.output_tokens ?? 0, estimatedCostUsd: 0 } };
  }
}
