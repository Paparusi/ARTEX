package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go"
)

// AnthropicLLM wraps Claude API for red team exploitation
type AnthropicLLM struct {
	client *anthropic.Client
	model  string
}

// NewAnthropicLLM creates LLM client
func NewAnthropicLLM(apiKey string) *AnthropicLLM {
	client := anthropic.NewClient(apiKey)
	return &AnthropicLLM{
		client: client,
		model:  "claude-opus-5-6", // Latest model
	}
}

// GenerateExploitVariants uses Claude to create attack variants
func (a *AnthropicLLM) GenerateExploitVariants(ctx context.Context, finding map[string]interface{}) ([]map[string]interface{}, error) {
	prompt := fmt.Sprintf(`You are a red team offensive security expert. Analyze this vulnerability and generate 10+ aggressive exploit variants:

**Vulnerability Type:** %v
**Original Payload:** %v
**Target Parameters:** %v
**Original Evidence:** %v

Generate variants for:
1. Encoding bypasses (URL, unicode, ASCII, HTML entities, case variation)
2. Parameter mutations (null bytes, comments, stacking, pooling)
3. Timing attacks (delays, race conditions, async execution)
4. Blind exploitation (time-based, out-of-band, boolean)
5. WAF/IDS evasion (fragmentation, obfuscation, protocol confusion)

For each variant provide:
- payload: exact attack string
- description: what this targets
- expected_indicator: how to detect success (error message, timing, response content)
- confidence: high|medium|low

Output ONLY valid JSON array, no markdown or extra text.`,
		finding["type"], finding["payload"], finding["target"], finding["evidence"])

	response, err := a.client.Messages.New(ctx, &anthropic.MessageNewParams{
		Model: anthropic.String(a.model),
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(prompt),
		},
		MaxTokens: anthropic.Int(4000),
	})
	if err != nil {
		return nil, err
	}

	// Parse response
	var variants []map[string]interface{}
	if len(response.Content) > 0 {
		if textBlock, ok := response.Content[0].(*anthropic.TextBlock); ok {
			err = json.Unmarshal([]byte(textBlock.Text), &variants)
			if err != nil {
				return nil, fmt.Errorf("failed to parse variants: %w", err)
			}
		}
	}

	return variants, nil
}

// AnalyzeExploitResponse uses Claude to interpret attack results
func (a *AnthropicLLM) AnalyzeExploitResponse(ctx context.Context, payload string, response interface{}) (bool, string, error) {
	prompt := fmt.Sprintf(`Analyze this exploit response to determine if vulnerability confirmed:

**Payload Sent:** %v
**Response Received:** %v

Determine:
1. Is vulnerability confirmed? (yes|no|inconclusive)
2. What indicators prove it? (error message, timing, unexpected data)
3. Confidence level? (high|medium|low)
4. Next step? (try variant|confirmed|needs_manual_review)

Output JSON: {"success": bool, "reason": string, "confidence": string, "next_step": string}`,
		payload, response)

	msgResponse, err := a.client.Messages.New(ctx, &anthropic.MessageNewParams{
		Model: anthropic.String(a.model),
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(prompt),
		},
		MaxTokens: anthropic.Int(500),
	})
	if err != nil {
		return false, "", err
	}

	var result struct {
		Success    bool   `json:"success"`
		Reason     string `json:"reason"`
		Confidence string `json:"confidence"`
		NextStep   string `json:"next_step"`
	}

	if len(msgResponse.Content) > 0 {
		if textBlock, ok := msgResponse.Content[0].(*anthropic.TextBlock); ok {
			err = json.Unmarshal([]byte(textBlock.Text), &result)
			if err != nil {
				return false, "", fmt.Errorf("failed to parse analysis: %w", err)
			}
		}
	}

	return result.Success, result.Reason, nil
}

// DecidePostExploitation uses Claude to plan post-ex strategy
func (a *AnthropicLLM) DecidePostExploitation(ctx context.Context, targetOS, targetRole string, exploitSuccess map[string]interface{}) (map[string]interface{}, error) {
	prompt := fmt.Sprintf(`Post-exploitation strategy recommendation:

**Target:** %v (%v)
**Successful Exploit:** %v

Recommend:
1. Payload type: meterpreter|beacon|agent|custom_shell
2. Persistence: service|registry|cron|launchd|webshell
3. Privilege escalation: kernel|dll_hijacking|token_abuse|setuid|sudo
4. Lateral movement: psexec|wmi|ssh|pass_the_hash|kerberoasting
5. Data exfil: http|dns|smb|custom

Output JSON: {"payload_type": string, "persistence": string, "privesc": string, "lateral_move": string, "exfil": string, "rationale": string}`,
		targetOS, targetRole, exploitSuccess)

	msgResponse, err := a.client.Messages.New(ctx, &anthropic.MessageNewParams{
		Model: anthropic.String(a.model),
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(prompt),
		},
		MaxTokens: anthropic.Int(500),
	})
	if err != nil {
		return nil, err
	}

	var strategy map[string]interface{}
	if len(msgResponse.Content) > 0 {
		if textBlock, ok := msgResponse.Content[0].(*anthropic.TextBlock); ok {
			err = json.Unmarshal([]byte(textBlock.Text), &strategy)
			if err != nil {
				return nil, fmt.Errorf("failed to parse strategy: %w", err)
			}
		}
	}

	return strategy, nil
}

// GenerateReport uses Claude to write exploitation narrative
func (a *AnthropicLLM) GenerateReport(ctx context.Context, finding map[string]interface{}, exploitPath []map[string]interface{}) (string, error) {
	prompt := fmt.Sprintf(`Generate a professional red team exploitation report:

**Finding:** %v
**Exploitation Path:** %v

Report should include:
1. Vulnerability overview
2. Attack methodology
3. Proof of concept (step-by-step)
4. Impact assessment
5. Remediation recommendations
6. Evidence screenshots/logs

Format: Markdown, professional tone, government-ready.`,
		finding, exploitPath)

	msgResponse, err := a.client.Messages.New(ctx, &anthropic.MessageNewParams{
		Model: anthropic.String(a.model),
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(prompt),
		},
		MaxTokens: anthropic.Int(2000),
	})
	if err != nil {
		return "", err
	}

	if len(msgResponse.Content) > 0 {
		if textBlock, ok := msgResponse.Content[0].(*anthropic.TextBlock); ok {
			return textBlock.Text, nil
		}
	}

	return "", fmt.Errorf("no response from Claude")
}
