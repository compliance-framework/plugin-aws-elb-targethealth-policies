package compliance_framework.elbv2_target_health_state_test

import data.compliance_framework.elbv2_target_health_state as policy

target_health_input(state) := {
	"schema_version": "v1",
	"source": "aws-elbv2",
	"account": {"account_id": "123456789012"},
	"region": {"name": "us-east-1"},
	"resource": {
		"id": "targetgroup/my-tg/abc123/i-0123",
		"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/my-tg/abc123",
		"type": "target-health",
	},
	"config": {
		"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/my-tg/abc123",
		"target_id": "i-0123456789abcdef0",
		"target_health_state": state,
	},
}

target_health_input_missing_state := {
	"schema_version": "v1",
	"source": "aws-elbv2",
	"account": {"account_id": "123456789012"},
	"region": {"name": "us-east-1"},
	"resource": {
		"id": "targetgroup/my-tg/abc123/i-0123",
		"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/my-tg/abc123",
		"type": "target-health",
	},
	"config": {
		"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/my-tg/abc123",
		"target_id": "i-0123456789abcdef0",
	},
}

target_health_input_with_port(port) := object.union(
	target_health_input("healthy"),
	{"config": {"target_port": port}},
)

test_healthy_target_has_no_violation if {
	count(policy.violation) == 0 with input as target_health_input("healthy")
}

test_unhealthy_target_has_violation if {
	count(policy.violation) == 1 with input as target_health_input("unhealthy")
}

test_unhealthy_exception_has_no_violation if {
	count(policy.violation) == 0 with input as target_health_input("unhealthy") with data.allowed_unhealthy_target_ids as ["i-0123456789abcdef0"] # regal ignore:unresolved-reference
}

test_unhealthy_draining_target_has_violation if {
	count(policy.violation) == 1 with input as target_health_input("unhealthy.draining")
	policy.violation[{"id": "target_unhealthy"}] with input as target_health_input("unhealthy.draining")
	not policy.skip_reason with input as target_health_input("unhealthy.draining")
}

test_unhealthy_draining_exception_has_no_violation if {
	count(policy.violation) == 0 with input as target_health_input("unhealthy.draining") with data.allowed_unhealthy_target_ids as ["i-0123456789abcdef0"] # regal ignore:unresolved-reference
	not policy.skip_reason with input as target_health_input("unhealthy.draining") with data.allowed_unhealthy_target_ids as ["i-0123456789abcdef0"] # regal ignore:unresolved-reference
}

test_draining_target_has_no_violation if {
	count(policy.violation) == 0 with input as target_health_input("draining")
	not policy.skip_reason with input as target_health_input("draining")
}

test_unused_target_has_no_violation if {
	count(policy.violation) == 0 with input as target_health_input("unused")
}

test_initial_target_has_no_violation if {
	count(policy.violation) == 0 with input as target_health_input("initial")
}

test_unavailable_target_has_no_violation_by_default if {
	count(policy.violation) == 0 with input as target_health_input("unavailable")
}

test_unavailable_target_has_violation_when_configured if {
	count(policy.violation) == 1 with input as target_health_input("unavailable") with data.treat_unavailable_as_failure as true # regal ignore:unresolved-reference
}

test_unavailable_exception_has_no_violation_when_configured if {
	count(policy.violation) == 0 with input as target_health_input("unavailable") with data.treat_unavailable_as_failure as true with data.allowed_unhealthy_target_ids as ["i-0123456789abcdef0"] # regal ignore:unresolved-reference
}

test_unknown_target_health_state_skipped if {
	count(policy.violation) == 0 with input as target_health_input("weird-future-state")
	policy.skip_reason with input as target_health_input("weird-future-state")
}

test_unknown_draining_state_skipped if {
	count(policy.violation) == 0 with input as target_health_input("initial.draining")
	policy.skip_reason with input as target_health_input("initial.draining")
}

test_missing_target_health_state_skipped if {
	count(policy.violation) == 0 with input as target_health_input_missing_state
	policy.skip_reason with input as target_health_input_missing_state
}

test_non_target_health_record_skipped if {
	inp := {"resource": {
		"type": "loadbalancer",
		"id": "app/my-alb/abc123",
	}}

	count(policy.violation) == 0 with input as inp
	policy.skip_reason with input as inp
}

test_title_and_description_name_target_without_port if {
	inp := target_health_input("healthy")
	policy.title == "Validate target health for i-0123456789abcdef0" with input as inp
	policy.description == "Target i-0123456789abcdef0 reports health state \"healthy\"." with input as inp
}

test_title_and_description_ignore_null_port if {
	inp := target_health_input_with_port(null)
	policy.title == "Validate target health for i-0123456789abcdef0" with input as inp
	policy.description == "Target i-0123456789abcdef0 reports health state \"healthy\"." with input as inp
}

test_title_and_description_name_target_port if {
	inp := target_health_input_with_port(8080)
	policy.title == "Validate target health for i-0123456789abcdef0 on port 8080" with input as inp
	policy.description == "Target i-0123456789abcdef0 on port 8080 reports health state \"healthy\"." with input as inp
}

test_risk_templates_list_every_violation_id if {
	unhealthy := {v.id | some v, _ in policy.violation} with input as target_health_input("unhealthy")
	unavailable := {v.id | some v, _ in policy.violation} with input as target_health_input("unavailable") with data.treat_unavailable_as_failure as true # regal ignore:unresolved-reference
	listed := {id | some template in policy.risk_templates; some id in object.get(template, "violation_ids", [])}
	listed == unhealthy | unavailable
	listed == {"target_unhealthy", "target_unavailable"}
}
