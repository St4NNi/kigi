<script setup lang="ts">
import { computed, ref } from 'vue'

export interface BarPoint {
  key: string
  label: string
  value: number
  detail?: string
}

const props = defineProps<{ points: BarPoint[]; format: (value: number) => string; title: string }>()
const hover = ref<number | null>(null)

/** A round axis maximum (1, 2, 2.5 or 5 times a power of ten). */
const top = computed(() => {
  const max = Math.max(0, ...props.points.map((point) => point.value))
  if (max <= 0) return 1
  const power = 10 ** Math.floor(Math.log10(max))
  const step = [1, 2, 2.5, 5, 10].find((factor) => factor * power >= max) ?? 10
  return step * power
})
const ticks = computed(() => [top.value, top.value / 2, 0])
const active = computed(() => (hover.value === null ? null : (props.points[hover.value] ?? null)))
const axisLabels = computed(() => {
  const count = props.points.length
  if (!count) return []
  const picks = new Set([0, Math.floor((count - 1) / 2), count - 1])
  return [...picks].map((index) => ({ index, label: props.points[index]!.label }))
})
</script>

<template>
  <div class="relative" role="img" :aria-label="title">
    <div class="flex h-48 gap-3">
      <div class="flex w-14 shrink-0 flex-col justify-between py-px text-right font-mono text-[10px] text-faint">
        <span v-for="tick in ticks" :key="tick" class="-translate-y-1/2 first:translate-y-0 last:translate-y-0">{{ format(tick) }}</span>
      </div>
      <div class="relative flex-1">
        <div class="pointer-events-none absolute inset-0 flex flex-col justify-between">
          <div v-for="tick in ticks" :key="tick" class="border-t border-dashed border-line first:border-solid last:border-solid" />
        </div>
        <div class="absolute inset-0 flex items-end gap-[2px]" @mouseleave="hover = null">
          <div
            v-for="(point, index) in points"
            :key="point.key"
            class="relative flex h-full min-w-0 flex-1 cursor-default items-end"
            :aria-label="`${point.label}: ${format(point.value)}`"
            @mouseenter="hover = index"
          >
            <div
              class="w-full rounded-t-[4px] bg-chart transition-opacity"
              :class="hover !== null && hover !== index ? 'opacity-45' : ''"
              :style="{ height: `${(point.value / top) * 100}%`, minHeight: point.value > 0 ? '2px' : '0' }"
            />
          </div>
        </div>
        <div
          v-if="active && hover !== null"
          class="card pointer-events-none absolute -top-2 z-10 -translate-x-1/2 -translate-y-full px-2.5 py-1.5 text-xs whitespace-nowrap shadow-lg shadow-black/30"
          :style="{ left: `${((hover + 0.5) / points.length) * 100}%` }"
        >
          <p class="text-faint">{{ active.label }}</p>
          <p class="num font-medium">{{ format(active.value) }}</p>
          <p v-if="active.detail" class="num text-[11px] text-muted">{{ active.detail }}</p>
        </div>
      </div>
    </div>
    <div class="relative mt-1.5 ml-[4.25rem] h-4 font-mono text-[10px] text-faint">
      <span
        v-for="item in axisLabels"
        :key="item.index"
        class="absolute -translate-x-1/2 whitespace-nowrap first:translate-x-0 last:-translate-x-full"
        :style="{ left: item.index === 0 ? '0%' : item.index === points.length - 1 ? '100%' : `${((item.index + 0.5) / points.length) * 100}%` }"
      >
        {{ item.label }}
      </span>
    </div>
  </div>
</template>
