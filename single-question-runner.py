#!/usr/bin/env python3
"""Run a single RFP question through the agent and show pass/fail + raw output."""

import os, json, sys
from typing import Optional
from dotenv import load_dotenv
load_dotenv()

import anthropic

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY")
if not ANTHROPIC_API_KEY:
    print("FAIL: ANTHROPIC_API_KEY not set"); sys.exit(1)

client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
MODEL = "claude-sonnet-4-20250514"

# ── Knowledge Base ─────────────────────────────────────────────────────────────
KNOWLEDGE_BASE = {
    "compliance_certs": {
        "content": (
            "Helios Security Compliance Certifications (current as of 2025):\n"
            "• SOC 2 Type II — most recent audit completed December 2024 by Deloitte. Report covers "
            "Security, Availability, and Confidentiality trust service criteria.\n"
            "• ISO 27001:2022 — certified March 2024 by BSI Group. Covers ISMS for all production "
            "infrastructure and software development lifecycle.\n"
            "• FedRAMP Moderate — authorized April 2024 via 3PAO assessment by Coalfire. ATO issued "
            "by GSA. Covers GovCloud deployment region (us-gov-east-1).\n"
            "• PCI DSS 4.0 — Level 1 Service Provider. QSA assessment December 2023 by Trustwave. "
            "Applicable to customers processing cardholder data.\n"
            "• HIPAA — self-attested with third-party BAA available. Annual risk assessment "
            "completed September 2024.\n"
            "• StateRAMP Active — authorized Q1 2025 for state and local government customers. "
            "Covers the same GovCloud infrastructure as FedRAMP Moderate.\n"
            "All certificates available on request. Shared audit reports under NDA."
        ),
        "tags": ["compliance", "certifications", "soc2", "iso27001", "fedramp", "pci", "hipaa",
                 "stateramp", "audit", "type2", "authorized", "certified", "frameworks",
                 "state", "federal", "government", "programs", "24 months", "recent"],
        "source": "Helios Compliance & Certifications Register 2025"
    },
    "data_residency_eu": {
        "content": (
            "EU Data Residency & GDPR Compliance:\n"
            "Helios provides dedicated EU infrastructure in Frankfurt (AWS eu-central-1) and Dublin "
            "(AWS eu-west-1). Customer data never leaves the selected region. A GDPR Data Processing "
            "Agreement (DPA) is available and pre-signed per Art. 28 GDPR. Data deletion per Art. 17 "
            "executed within 30 days of contract termination. Helios is SOC 2 Type II and "
            "ISO 27001:2022 certified. EU Standard Contractual Clauses (SCCs) included in DPA. "
            "Sub-processor list available at helios.security/sub-processors."
        ),
        "tags": ["gdpr", "data residency", "eu", "dpa", "privacy", "compliance", "europe",
                 "frankfurt", "dublin", "sccs", "data protection"],
        "source": "Helios Data Sovereignty & Privacy Whitepaper v3.1"
    },
    "past_rfp_compliance_answer": {
        "content": (
            "From NovaTech RFP Response (July 2024) — compliance section:\n"
            "Helios holds SOC 2 Type II (Deloitte, Dec 2023), ISO 27001:2022 (BSI, Mar 2024), "
            "FedRAMP Moderate (Coalfire/GSA, Apr 2024), PCI DSS 4.0 Level 1 (Trustwave, Dec 2023), "
            "HIPAA self-attestation, and StateRAMP Active (Q1 2025). Our compliance posture is "
            "reviewed annually and certificates are available on request under NDA."
        ),
        "tags": ["compliance", "certifications", "rfp", "soc2", "fedramp", "iso27001", "pci",
                 "hipaa", "stateramp", "state", "federal", "frameworks", "authorized", "programs"],
        "source": "NovaTech RFP Response — July 2024"
    },
    "threat_detection": {
        "content": (
            "Helios Sentinel real-time threat detection:\n"
            "Detection engine ingests endpoint telemetry (process events, file system changes, "
            "network connections), cloud workload logs (AWS CloudTrail, Azure Activity Log, GCP "
            "Audit Log), network flow data (NetFlow v9/IPFIX), and email gateway events.\n"
            "SIEM correlation engine: 50,000 events/sec per tenant.\n"
            "Detection latency: 2.3 seconds avg for signature-based; 18 seconds avg for behavioral.\n"
            "True positive rate: 99.7% on top 100 rules (MITRE ATT&CK validated quarterly).\n"
            "Behavioral analysis + ML anomaly detection included."
        ),
        "tags": ["technical", "detection", "latency", "siem", "edr", "epp", "behavioral",
                 "signature", "ml", "anomaly", "endpoint", "cloud", "threat", "mitre"],
        "source": "Helios Platform Architecture Doc v4.2"
    },
}

# ── Tool definition ─────────────────────────────────────────────────────────────
TOOLS = [{
    "name": "search_kb",
    "description": "Search the Helios knowledge base for relevant information.",
    "input_schema": {
        "type": "object",
        "properties": {
            "query": {"type": "string", "description": "Search query"},
            "category": {"type": "string", "description": "Optional category filter",
                         "enum": ["technical", "compliance", "pricing", "company-info"]}
        },
        "required": ["query"]
    }
}]

def search_kb(query: str, category: Optional[str] = None) -> list[dict]:
    query_terms = query.lower().split()
    results = []
    for entry_id, entry in KNOWLEDGE_BASE.items():
        entry_text = (entry["content"] + " " + " ".join(entry["tags"])).lower()
        overlap = sum(1 for t in query_terms if t in entry_text)
        if category and category.lower() in [t.lower() for t in entry["tags"]]:
            overlap += 5
        if overlap > 0:
            results.append({
                "id": entry_id,
                "content": entry["content"],
                "source": entry["source"],
                "relevance_score": overlap
            })
    results.sort(key=lambda x: x["relevance_score"], reverse=True)
    return results[:3]

SYSTEM_PROMPT = """You are an expert RFP response specialist for Helios Security, a cybersecurity vendor.
Your job is to answer RFP questions accurately using the knowledge base.

For each question:
1. Search the knowledge base with relevant queries
2. Synthesize a clear, specific answer using retrieved information
3. Return ONLY valid JSON in this exact format (no markdown, no extra text):
{
  "question_id": "<id>",
  "category": "<category>",
  "answer": "<detailed answer>",
  "sources": ["<source1>", "<source2>"],
  "confidence": "<high|medium|low>",
  "flags": []
}

Rules:
- Use specific data from the KB (dates, numbers, names)
- List all sources you used
- Set confidence=low and add a flag if the KB lacks relevant information
- Never invent data not in the KB"""

def answer_question(question_id: str, question_text: str, category: str) -> dict:
    messages = [{
        "role": "user",
        "content": f"Question ID: {question_id}\nCategory: {category}\n\nQuestion: {question_text}"
    }]

    tool_calls_made = 0
    for turn in range(6):
        response = client.messages.create(
            model=MODEL,
            max_tokens=2000,
            system=SYSTEM_PROMPT,
            tools=TOOLS,
            messages=messages
        )

        if response.stop_reason == "tool_use":
            tool_results = []
            for block in response.content:
                if block.type == "tool_use":
                    tool_calls_made += 1
                    args = block.input
                    print(f"    Tool call #{tool_calls_made}: search_kb(query='{args['query'][:55]}...')")
                    kb_results = search_kb(args.get("query", ""), args.get("category"))
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": json.dumps(kb_results)
                    })
            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": tool_results})

        elif response.stop_reason == "end_turn":
            for block in response.content:
                if hasattr(block, "text"):
                    text = block.text.strip()
                    if text.startswith("```"):
                        text = text.split("```")[1]
                        if text.startswith("json"):
                            text = text[4:]
                        text = text.strip()
                    try:
                        return json.loads(text)
                    except json.JSONDecodeError:
                        return {"question_id": question_id, "category": category,
                                "answer": text, "sources": [], "confidence": "low",
                                "flags": ["parse_error"]}
            break
        else:
            break

    return {"question_id": question_id, "category": category,
            "answer": "No response", "sources": [], "confidence": "low",
            "flags": ["no_response"]}


# ── Run the question ─────────────────────────────────────────────────────────────
QUESTION = {
    "id": "SURPRISE_1",
    "category": "compliance",
    "text": "Which compliance frameworks has Helios been authorized or certified under in the past 24 months? Please include all state and federal programs."
}

print("=" * 70)
print(f"Running: {QUESTION['id']} ({QUESTION['category']})")
print(f"Question: {QUESTION['text']}")
print("=" * 70)

result = answer_question(QUESTION["id"], QUESTION["text"], QUESTION["category"])

# ── Pass / Fail evaluation ───────────────────────────────────────────────────────
CHECKS = {
    "has_sources":        bool(result.get("sources")),
    "valid_confidence":   result.get("confidence") in ("high", "medium", "low"),
    "no_parse_error":     "parse_error" not in result.get("flags", []),
    "answer_length_ok":   len(result.get("answer", "")) > 100,
    "mentions_fedramp":   "fedramp" in result.get("answer", "").lower(),
    "mentions_soc2":      any(k in result.get("answer", "").lower() for k in ["soc 2", "soc2"]),
    "mentions_iso27001":  any(k in result.get("answer", "").lower() for k in ["iso 27001", "iso27001"]),
    "mentions_stateramp": any(k in result.get("answer", "").lower() for k in ["stateramp", "state ramp"]),
    "mentions_hipaa":     "hipaa" in result.get("answer", "").lower(),
    "mentions_pci":       any(k in result.get("answer", "").lower() for k in ["pci", "pci dss"]),
    "high_confidence":    result.get("confidence") == "high",
}

passed = sum(1 for v in CHECKS.values() if v)
total  = len(CHECKS)

print()
print("=" * 70)
print("EVAL RESULTS")
print("=" * 70)
for name, ok in CHECKS.items():
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")

print()
print(f"  Score: {passed}/{total} checks passed")
print()
print("=" * 70)
print("RAW OUTPUT")
print("=" * 70)
print(json.dumps(result, indent=2))
print()
print("=" * 70)
print(f"OVERALL: {'PASS' if passed == total else 'FAIL'} ({passed}/{total})")
print("=" * 70)
