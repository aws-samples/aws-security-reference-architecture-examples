########################################################################
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
########################################################################
variable "organization_id" {
  description = "AWS Organizations ID"
  type        = string
}

variable "management_account_id" {
  description = "Organization Management Account ID"
  type        = string
}

variable "home_region" {
  description = "Name of the Control Tower home region"
  type        = string
}

variable "audit_account_id" {
  description = "AWS Account ID of the Control Tower Audit account."
  type        = string
}

variable "log_archive_account_id" {
  description = "AWS Account ID of the Control Tower Log Archive account."
  type        = string
}

variable "sra_solution_name" {
  type        = string
  description = "The SRA solution name. The default value is the folder name of the solution."
  default     = "sra-inspector-org"

  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.sra_solution_name))
    error_message = "Invalid SRA solution name. It must contain only lowercase alphanumeric characters and dashes."
  }
}

variable "inspector_org_lambda_function_name" {
  description = "Lambda function name"
  type        = string
  default     = "sra-inspector-org"
}

variable "inspector_org_lambda_role_name" {
  description = "Inspector configuration Lambda role name"
  type        = string
  default     = "sra-inspector-org-lambda"
}

variable "inspector_configuration_role_name" {
  description = "Inspector Configuration role to assume in the delegated administrator account"
  type        = string
  default     = "sra-inspector-configuration"
}

variable "inspector_control_tower_regions_only" {
  description = "Only enable in the Control Tower governed regions"
  type        = bool
  default     = true
}

variable "enabled_regions" {
  description = "(Optional) Enabled regions (AWS regions, separated by commas). Leave blank to enable all regions."
  type        = string
  default     = ""
}

variable "ecr_rescan_duration" {
  description = "ECR Rescan Duration"
  type        = string
}

variable "ecr_pull_date_rescan_duration" {
  description = "(Optional) ECR re-scan duration for the image last-in-use or pull date (DAYS_3, DAYS_7, DAYS_14, DAYS_30, DAYS_60, DAYS_90, DAYS_180). Leave empty to not send this setting."
  type        = string
  default     = ""

  validation {
    condition     = contains(["", "DAYS_3", "DAYS_7", "DAYS_14", "DAYS_30", "DAYS_60", "DAYS_90", "DAYS_180"], var.ecr_pull_date_rescan_duration)
    error_message = "ecr_pull_date_rescan_duration must be one of ['', 'DAYS_3', 'DAYS_7', 'DAYS_14', 'DAYS_30', 'DAYS_60', 'DAYS_90', 'DAYS_180']."
  }
}

variable "ecr_pull_date_rescan_mode" {
  description = "(Optional) Date the ECR image re-scan duration is measured from (LAST_IN_USE_AT or LAST_PULL_DATE). Leave empty to not send this setting."
  type        = string
  default     = ""

  validation {
    condition     = contains(["", "LAST_IN_USE_AT", "LAST_PULL_DATE"], var.ecr_pull_date_rescan_mode)
    error_message = "ecr_pull_date_rescan_mode must be one of ['', 'LAST_IN_USE_AT', 'LAST_PULL_DATE']."
  }
}

variable "ec2_scan_mode" {
  description = "(Optional) EC2 scan mode (EC2_HYBRID or EC2_SSM_AGENT_BASED). Leave empty to leave the scan mode unchanged."
  type        = string
  default     = ""

  validation {
    condition     = contains(["", "EC2_HYBRID", "EC2_SSM_AGENT_BASED"], var.ec2_scan_mode)
    error_message = "ec2_scan_mode must be one of ['', 'EC2_HYBRID', 'EC2_SSM_AGENT_BASED']."
  }
}

variable "scan_components" {
  description = "Components to scan (e.g., 'ec2,ecs')"
  type        = string
}

variable "disable_inspector" {
  description = "Set to true BEFORE removing/destroying the solution to reduce the chance of orphaned resources/configuraitons"
  type        = bool
  default     = false
}
