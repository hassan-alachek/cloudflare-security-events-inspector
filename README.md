# Cloudflare Security Events Inspector

A comprehensive Python tool for monitoring, analyzing, and reporting Cloudflare security events across multiple zones. This inspector automatically fetches blocked security events, generates detailed reports, and delivers insights through Slack notifications and S3-stored archives.

## Screenshots:
![screenshot1](images/Screenshot-1.png)
![screenshot2](images/Screenshot-2.png)

## Features

### Event Collection
- **Multi-Zone Support**: Automatically discovers and monitors all zones in your Cloudflare account
- **Comprehensive Rule Mapping**: Fetches and maps security rules from multiple sources:
  - Custom Firewall Rules
  - Rate Limiting Rules
  - Rulesets (WAF Managed Rules, Custom Rules, DDoS rules)
  - Legacy WAF Packages
- **Flexible Time Ranges**: Query events from the last N hours (configurable via environment variable)
- **Efficient Pagination**: Handles large datasets with automatic pagination for all API endpoints

### Data Processing
- **Detailed Event Enrichment**: Adds zone information and rule names to each security event
- **Multiple Export Formats**: 
  - JSON for structured data analysis
  - CSV for spreadsheet compatibility
  - Compressed tar.gz archives for efficient storage
- **Statistical Analysis**: Generates comprehensive summaries including:
  - Events by zone
  - Top blocked IP addresses
  - Top countries
  - ASN (Autonomous System Number) analysis
  - HTTP methods distribution
  - Targeted paths analysis

### Integration
- **AWS S3 Upload**: Automatically uploads report archives to S3 buckets with presigned URLs
- **Slack Notifications**: Sends detailed security reports with download links directly to Slack channels
- **Progress Tracking**: Real-time logging of all operations with detailed progress indicators

## Requirements

- Python 3.13 or higher
- Active Cloudflare account with API token
- AWS credentials (for S3 upload functionality)
- Slack Bot Token (optional, for notifications)

## Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd "Cloudflare Security Events Inspector"
```

2. Install dependencies using uv (recommended):
```bash
uv pip install -r pyproject.toml
```

Or using pip:
```bash
pip install -r requirements.txt
```

## Configuration

The application uses environment variables for configuration. Set the following variables before running:

### Required Variables
```bash
export CLOUDFLARE_API_TOKEN="your_cloudflare_api_token"
```

### Optional Variables
```bash
# Time range for event query (default: 24 hours)
export HOURS_TO_QUERY="24"

# AWS S3 configuration
export BUCKET_NAME="your-s3-bucket-name"
export AWS_DEFAULT_REGION="eu-central-1"

# Slack integration
export SLACK_BOT_TOKEN="xoxb-your-slack-bot-token"
export SLACK_CHANNEL_ID="C01234567890"
```

### Getting Your Cloudflare API Token

1. Log in to your Cloudflare dashboard
2. Go to "My Profile" > "API Tokens"
3. Create a token with the following permissions:
   - Zone > Firewall Services > Read
   - Zone > Zone > Read
   - Account > Account Analytics > Read

### Setting Up AWS S3

1. Create an S3 bucket in your AWS account
2. Ensure your AWS credentials are configured:
   - Via environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`)
   - Via AWS CLI configuration (`~/.aws/credentials`)
   - Via IAM role (if running on EC2/Lambda)

### Setting Up Slack Integration

1. Create a Slack app in your workspace
2. Add the `chat:write` OAuth scope
3. Install the app to your workspace
4. Copy the Bot User OAuth Token
5. Invite the bot to your desired channel

## Usage

### Basic Execution

Run the inspector:
```bash
python cloudflare_security_inspector.py
```

### AWS Sam deploy:

1- Make sure to create the needed SSM Secret before running the sam commands:
```bash
aws ssm put-parameter --name '/management/cloudflare/CLOUDFLARE_API_TOKEN' --value 'YOUR_TOKEN'  --type 'SecureString'  --region ${REGION}

aws ssm put-parameter --name '/management/slack/CLOUDFLARE_SLACK_BOT_TOKEN' --value 'YOUR_TOKEN'  --type 'SecureString'  --region ${REGION}
```
2- Run the following commands:
```bash
sam validate
sam build
sam deploy
```

### Example Output

The tool will:
1. Fetch all zones from your Cloudflare account
2. Collect security rules for each zone
3. Query firewall events for the specified time range
4. Generate JSON and CSV reports
5. Create a compressed tar.gz archive
6. Upload the archive to S3
7. Send a summary notification to Slack (if configured)

### Output Files

The tool generates timestamped files:
- `firewall_events_all_zones_YYYYMMDD_HHMMSS.tar.gz` - Compressed archive containing:
  - `firewall_events_all_zones_YYYYMMDD_HHMMSS.json` - Full event data
  - `firewall_events_all_zones_YYYYMMDD_HHMMSS.csv` - Tabular event data

## Architecture

### Main Components

- **Zone Discovery**: Automatically fetches all zones from your Cloudflare account
- **Rule Mapping**: Aggregates rules from multiple Cloudflare API endpoints
- **Event Fetching**: Uses GraphQL API with pagination to retrieve all security events
- **Data Enrichment**: Adds contextual information (zone names, rule names) to events
- **Report Generation**: Creates multiple output formats with compression
- **Cloud Integration**: Uploads to S3 and generates presigned URLs
- **Notification System**: Sends formatted Slack messages with statistics

### API Endpoints Used

The tool interacts with several Cloudflare API endpoints:
- REST API for zone discovery and rule fetching
- GraphQL API for efficient event querying
- Supports both deprecated (for backward compatibility) and current API versions

## Logging

The application uses Python's built-in logging with INFO level by default. All operations are logged with clear indicators:
- `[+]` Success messages
- `[-]` Error messages
- Progress bars for paginated operations

## Error Handling

The tool includes comprehensive error handling for:
- Network timeouts and connection errors
- API rate limiting
- Invalid credentials
- Missing permissions
- S3 upload failures
- Slack API errors

## Use Cases

- **Security Monitoring**: Track and analyze security threats across your infrastructure
- **Compliance Reporting**: Generate periodic security reports for auditing purposes
- **Incident Response**: Quickly identify attack patterns and sources
- **Threat Intelligence**: Analyze blocked IPs, ASNs, and countries for threat patterns
- **Team Collaboration**: Share security insights with your team via Slack

## Limitations

- Cloudflare API rate limits apply (consult Cloudflare documentation)
- GraphQL query returns maximum 10,000 events per request (handled via pagination)
- Some legacy WAF package endpoints may require additional permissions


## Acknowledgments

Built with:
- [Requests](https://requests.readthedocs.io/) - HTTP library
- [Polars](https://pola.rs/) - Fast DataFrame library
- [Boto3](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html) - AWS SDK
- [Slack SDK](https://slack.dev/python-slack-sdk/) - Slack integration
- [Certifi](https://github.com/certifi/python-certifi) - SSL certificate handling

