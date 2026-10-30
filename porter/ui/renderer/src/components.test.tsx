// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CopyValue } from './components'
import { I18nProvider } from './i18n'

function setCopy(copyText: (text: string) => Promise<void>): void {
  ;(window as unknown as { teleporter: { copyText: typeof copyText } }).teleporter = { copyText }
}

describe('CopyValue', () => {
  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it('shows copied feedback after a successful copy', async () => {
    const copyText = vi.fn().mockResolvedValue(undefined)
    setCopy(copyText)
    render(
      <I18nProvider language="en">
        <CopyValue value="10.0.0.1" />
      </I18nProvider>,
    )

    fireEvent.click(screen.getByRole('button'))

    expect(await screen.findByText('Copied')).toBeTruthy()
    expect(copyText).toHaveBeenCalledWith('10.0.0.1')
  })

  it('reverts the copied label after a short delay', async () => {
    vi.useFakeTimers()
    setCopy(vi.fn().mockResolvedValue(undefined))
    render(
      <I18nProvider language="en">
        <CopyValue value="10.0.0.1" />
      </I18nProvider>,
    )

    fireEvent.click(screen.getByRole('button'))
    await act(async () => {
      await Promise.resolve()
    })
    expect(screen.getByText('Copied')).toBeTruthy()

    await act(async () => {
      vi.advanceTimersByTime(1600)
    })
    expect(screen.getByText('Copy')).toBeTruthy()
  })

  it('shows failure feedback when the copy fails', async () => {
    setCopy(vi.fn().mockRejectedValue(new Error('clipboard unavailable')))
    render(
      <I18nProvider language="en">
        <CopyValue value="10.0.0.1" />
      </I18nProvider>,
    )

    fireEvent.click(screen.getByRole('button'))

    expect(await screen.findByText('Copy failed')).toBeTruthy()
  })
})
