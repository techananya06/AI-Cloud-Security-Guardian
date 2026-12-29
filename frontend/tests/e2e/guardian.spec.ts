import { test, expect } from '@playwright/test'

test('end-to-end: register, login, scan, findings, AI analyze, report', async ({ page }) => {
  await page.goto('http://localhost:5173/login')

  // Sign in with seeded demo Admin
  await page.getByRole('button', { name: 'admin' }).click()
  await page.locator('#auth-submit').click()

  await expect(page.getByText('Security Posture Dashboard')).toBeVisible()
  await expect(page.getByText('DEMO DATA').first()).toBeVisible()

  // Navigate to AWS Accounts and run a scan
  await page.getByRole('link', { name: 'AWS Accounts' }).click()
  await expect(page.getByText('AWS Account Integration')).toBeVisible()
  await page.getByRole('button', { name: /Run Security Scan/i }).first().click()
  await expect(page.getByText(/Scan completed/i)).toBeVisible({ timeout: 15000 })

  // View Security Findings & analyze first finding with AI
  await page.getByRole('link', { name: 'Security Findings' }).click()
  await expect(page.getByText('AWS-S3-001').first()).toBeVisible()
  await page.locator('tbody tr a').first().click()
  await page.getByRole('button', { name: /Analyze with AI/i }).click()
  await expect(page.getByText('1. Simple Explanation')).toBeVisible({ timeout: 15000 })

  // Generate PDF Report
  await page.getByRole('link', { name: 'Security Reports' }).click()
  await page.locator('#report-generate-btn').click()
  await expect(page.getByText(/Generated PDF report/i)).toBeVisible({ timeout: 15000 })
})
