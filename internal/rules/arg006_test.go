package rules

import (
	"strings"
	"testing"
)

func TestARG006(t *testing.T) {
	rule := ARG006{}

	ghpSecret := "ghp_" + strings.Repeat("A", 36)
	ghPatSecret := "github_pat_" + strings.Repeat("b1", 15)
	skSecret := "sk-proj-" + strings.Repeat("x9", 14)
	awsSecret := "AKIA" + strings.Repeat("1234", 4)
	slackSecret := "xoxb-" + strings.Repeat("9", 12) + "-token"
	pemHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"

	tests := []struct {
		name      string
		content   string
		secret    string
		wantCount int
		wantLine  int
		wantCol   int
	}{
		{
			name: "env variable references are clean",
			content: "export GITHUB_TOKEN=$GITHUB_TOKEN\n" +
				"Use ${OPENAI_API_KEY} and short sk-demo prefix.\n",
			wantCount: 0,
		},
		{
			name: "official AWS documentation example keys are ignored",
			content: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n" +
				"AWS_BACKUP_KEY=AKIAI44QH8DHBEXAMPLE\n",
			wantCount: 0,
		},
		{
			name:      "real AWS key on same line as doc example key is still flagged",
			content:   "example=AKIAIOSFODNN7EXAMPLE real=" + awsSecret + "\n",
			secret:    awsSecret,
			wantCount: 1,
			wantLine:  1,
			wantCol:   35,
		},
		{
			name:      "GitHub classic PAT",
			content:   "token=" + ghpSecret + "\n",
			secret:    ghpSecret,
			wantCount: 1,
			wantLine:  1,
			wantCol:   7,
		},
		{
			name:      "GitHub fine-grained PAT",
			content:   "line1\npat: " + ghPatSecret + "\n",
			secret:    ghPatSecret,
			wantCount: 1,
			wantLine:  2,
			wantCol:   6,
		},
		{
			name:      "API secret key sk-",
			content:   "OPENAI_API_KEY=" + skSecret + "\n",
			secret:    skSecret,
			wantCount: 1,
			wantLine:  1,
			wantCol:   16,
		},
		{
			name:      "AWS access key ID",
			content:   "aws_key=" + awsSecret + "\n",
			secret:    awsSecret,
			wantCount: 1,
			wantLine:  1,
			wantCol:   9,
		},
		{
			name:      "Slack bot token",
			content:   "SLACK=" + slackSecret + "\n",
			secret:    slackSecret,
			wantCount: 1,
			wantLine:  1,
			wantCol:   7,
		},
		{
			name:      "PEM private key header",
			content:   pemHeader + "\n",
			secret:    pemHeader,
			wantCount: 1,
			wantLine:  1,
			wantCol:   1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := rule.Check(NewDocument("AGENTS.md", tc.content))
			if len(findings) != tc.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(findings), tc.wantCount, findings)
			}
			if tc.wantCount == 0 {
				return
			}
			f := findings[0]
			if f.RuleID != "ARG006" || f.Severity != SeverityError {
				t.Errorf("got %s/%s, want ARG006/error", f.RuleID, f.Severity)
			}
			if f.Line != tc.wantLine || f.Column != tc.wantCol {
				t.Errorf("location = %d:%d, want %d:%d", f.Line, f.Column, tc.wantLine, tc.wantCol)
			}
			if strings.Contains(f.Message, tc.secret) || strings.Contains(f.Hint, tc.secret) {
				t.Errorf("finding leaked secret value: %+v", f)
			}
		})
	}
}
